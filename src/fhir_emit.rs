use crate::compiler::{CompiledDialect, CompiledMessage, ObxValue};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use thiserror::Error;
use uuid::Uuid;

#[derive(Debug, Error)]
pub enum EmitError {
    #[error("Cannot emit Da Vinci PAS Claim/$submit: missing required {0}")]
    MissingPasData(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ValidationReport {
    pub valid: bool,
    pub profile: String,
    pub errors: Vec<String>,
    pub warnings: Vec<String>,
}

fn deterministic_urn_uuid(seed: &str) -> String {
    let id = Uuid::new_v5(&Uuid::NAMESPACE_OID, seed.as_bytes());
    format!("urn:uuid:{}", id)
}

/// Builds an atomic US Core 6.1.0 FHIR R4 transaction Bundle with `urn:uuid` cross-references
/// and conditional `PUT` requests (handling `OBX-11=C` corrections, `OBX-2=ED` DocumentReferences,
/// `ZDS` Study Instance UIDs, and `ADT^A40` patient merges).
pub fn emit_us_core_transaction_bundle(
    compiled: &CompiledMessage,
    dialect: &CompiledDialect,
) -> Value {
    let primary_id = compiled.patient.identifiers.first();
    let patient_seed = primary_id
        .map(|id| format!("patient:{}:{}", id.system, id.value))
        .unwrap_or_else(|| format!("patient:msg:{}", compiled.message_control_id));
    let patient_full_url = deterministic_urn_uuid(&patient_seed);

    let mut entries: Vec<Value> = Vec::new();

    // Build Patient identifiers
    let patient_identifiers: Vec<Value> = compiled
        .patient
        .identifiers
        .iter()
        .map(|id| {
            let mut obj = json!({
                "system": id.system,
                "value": id.value
            });
            if let Some(tc) = &id.type_code {
                obj["type"] = json!({
                    "coding": [{
                        "system": "http://terminology.hl7.org/CodeSystem/v2-0203",
                        "code": tc
                    }]
                });
            }
            obj
        })
        .collect();

    let mut patient_resource = json!({
        "resourceType": "Patient",
        "meta": {
            "profile": ["http://hl7.org/fhir/us/core/StructureDefinition/us-core-patient"]
        },
        "active": true,
        "identifier": patient_identifiers,
        "name": [{
            "use": "official",
            "family": compiled.patient.family_name,
            "given": compiled.patient.given_names
        }],
        "gender": compiled.patient.gender
    });

    if let Some(bd) = &compiled.patient.birth_date {
        patient_resource["birthDate"] = json!(bd);
    }
    if let Some(race_ext) = &compiled.patient.race_extension {
        patient_resource["extension"] = json!([race_ext]);
    }

    // ADT^A40 Patient Merge: link surviving patient -> prior merged patient(s) and deactivate prior
    if compiled.message_type == "ADT^A40" && !compiled.patient.merged_prior_identifiers.is_empty() {
        let mut links = Vec::new();
        for prior in &compiled.patient.merged_prior_identifiers {
            let prior_seed = format!("patient:{}:{}", prior.system, prior.value);
            let prior_full_url = deterministic_urn_uuid(&prior_seed);
            links.push(json!({
                "other": {
                    "reference": prior_full_url,
                    "identifier": {
                        "system": prior.system,
                        "value": prior.value
                    }
                },
                "type": "replaces"
            }));

            let prior_patient = json!({
                "resourceType": "Patient",
                "meta": {
                    "profile": ["http://hl7.org/fhir/us/core/StructureDefinition/us-core-patient"]
                },
                "active": false,
                "identifier": [{
                    "system": prior.system,
                    "value": prior.value
                }],
                "link": [{
                    "other": {
                        "reference": patient_full_url
                    },
                    "type": "replaced-by"
                }]
            });

            entries.push(json!({
                "fullUrl": prior_full_url,
                "resource": prior_patient,
                "request": {
                    "method": "PUT",
                    "url": format!("Patient?identifier={}|{}", prior.system, prior.value)
                }
            }));
        }
        patient_resource["link"] = json!(links);
    }

    let patient_request = if let Some(pid) = primary_id {
        json!({
            "method": "PUT",
            "url": format!("Patient?identifier={}|{}", pid.system, pid.value)
        })
    } else {
        json!({
            "method": "POST",
            "url": "Patient"
        })
    };

    // Place surviving Patient first in the transaction bundle
    entries.insert(
        0,
        json!({
            "fullUrl": patient_full_url,
            "resource": patient_resource,
            "request": patient_request
        }),
    );

    let mut observation_refs: Vec<Value> = Vec::new();
    let mut doc_refs: Vec<Value> = Vec::new();

    for obs in &compiled.observations {
        match &obs.value {
            ObxValue::EncapsulatedData {
                source_app,
                media_type,
                base64_data,
                ..
            } => {
                let doc_seed = format!("docref:{}:{}", compiled.message_control_id, obs.identifier_value);
                let doc_full_url = deterministic_urn_uuid(&doc_seed);
                let doc_status = if obs.status == "entered-in-error" {
                    "entered-in-error"
                } else {
                    "current"
                };

                let mut doc_resource = json!({
                    "resourceType": "DocumentReference",
                    "meta": {
                        "profile": ["http://hl7.org/fhir/us/core/StructureDefinition/us-core-documentreference"]
                    },
                    "identifier": [{
                        "system": dialect.observation_identifier_system,
                        "value": obs.identifier_value
                    }],
                    "status": doc_status,
                    "type": {
                        "coding": [{
                            "system": obs.code_system,
                            "code": obs.code,
                            "display": obs.display
                        }]
                    },
                    "category": [{
                        "coding": [{
                            "system": "http://hl7.org/fhir/us/core/CodeSystem/us-core-documentreference-category",
                            "code": "clinical-note",
                            "display": "Clinical Note"
                        }]
                    }],
                    "subject": {
                        "reference": patient_full_url
                    },
                    "description": format!("Encapsulated {} payload from {}", media_type, source_app),
                    "content": [{
                        "attachment": {
                            "contentType": media_type,
                            "data": base64_data,
                            "title": obs.display
                        }
                    }]
                });

                if let Some(dt) = &obs.effective_datetime {
                    doc_resource["date"] = json!(dt);
                }

                let req = if obs.is_correction {
                    json!({
                        "method": "PUT",
                        "url": format!("DocumentReference?identifier={}|{}", dialect.observation_identifier_system, obs.identifier_value)
                    })
                } else {
                    json!({
                        "method": "PUT",
                        "url": format!("DocumentReference?identifier={}|{}", dialect.observation_identifier_system, obs.identifier_value)
                    })
                };

                entries.push(json!({
                    "fullUrl": doc_full_url,
                    "resource": doc_resource,
                    "request": req
                }));
                doc_refs.push(json!({ "reference": doc_full_url }));
            }
            _ => {
                let obs_seed = format!("obs:{}:{}", dialect.observation_identifier_system, obs.identifier_value);
                let obs_full_url = deterministic_urn_uuid(&obs_seed);

                let mut obs_resource = json!({
                    "resourceType": "Observation",
                    "meta": {
                        "profile": ["http://hl7.org/fhir/us/core/StructureDefinition/us-core-observation-lab"]
                    },
                    "identifier": [{
                        "system": dialect.observation_identifier_system,
                        "value": obs.identifier_value
                    }],
                    "status": obs.status,
                    "category": [{
                        "coding": [{
                            "system": "http://terminology.hl7.org/CodeSystem/observation-category",
                            "code": "laboratory",
                            "display": "Laboratory"
                        }]
                    }],
                    "code": {
                        "coding": [{
                            "system": obs.code_system,
                            "code": obs.code,
                            "display": obs.display
                        }],
                        "text": obs.display
                    },
                    "subject": {
                        "reference": patient_full_url
                    }
                });

                if let Some(dt) = &obs.effective_datetime {
                    obs_resource["effectiveDateTime"] = json!(dt);
                }

                match &obs.value {
                    ObxValue::Quantity { value, unit, code } => {
                        obs_resource["valueQuantity"] = json!({
                            "value": value,
                            "unit": unit,
                            "system": "http://unitsofmeasure.org",
                            "code": code
                        });
                    }
                    ObxValue::Text(s) => {
                        obs_resource["valueString"] = json!(s);
                    }
                    ObxValue::CodeableConcept { code, display, system } => {
                        obs_resource["valueCodeableConcept"] = json!({
                            "coding": [{
                                "system": system,
                                "code": code,
                                "display": display
                            }],
                            "text": display
                        });
                    }
                    ObxValue::EncapsulatedData { .. } => unreachable!(),
                }

                let request = if let Some(put_url) = &obs.conditional_put_url {
                    json!({
                        "method": "PUT",
                        "url": put_url
                    })
                } else {
                    json!({
                        "method": "PUT",
                        "url": format!(
                            "Observation?identifier={}|{}",
                            dialect.observation_identifier_system, obs.identifier_value
                        )
                    })
                };

                entries.push(json!({
                    "fullUrl": obs_full_url,
                    "resource": obs_resource,
                    "request": request
                }));
                observation_refs.push(json!({ "reference": obs_full_url }));
            }
        }
    }

    // Emit DiagnosticReport for ORU messages or when ZDS / observations are present
    if !observation_refs.is_empty() || compiled.zds.is_some() {
        let report_id = compiled
            .filler_order_number
            .as_deref()
            .or(compiled.placer_order_number.as_deref())
            .unwrap_or(&compiled.message_control_id);
        let report_seed = format!("diagreport:{}:{}", dialect.observation_identifier_system, report_id);
        let report_full_url = deterministic_urn_uuid(&report_seed);

        let mut report_identifiers = vec![json!({
            "system": dialect.observation_identifier_system,
            "value": report_id
        })];

        if let Some(zds) = &compiled.zds {
            if !zds.study_instance_uid.is_empty() {
                report_identifiers.push(json!({
                    "system": "urn:dicom:uid",
                    "value": format!("urn:oid:{}", zds.study_instance_uid)
                }));
            }
        }

        let is_any_corrected = compiled.observations.iter().any(|o| o.is_correction);
        let report_status = if is_any_corrected { "corrected" } else { "final" };

        let mut diag_report = json!({
            "resourceType": "DiagnosticReport",
            "meta": {
                "profile": ["http://hl7.org/fhir/us/core/StructureDefinition/us-core-diagnosticreport-note"]
            },
            "identifier": report_identifiers,
            "status": report_status,
            "category": [{
                "coding": [{
                    "system": "http://loinc.org",
                    "code": if compiled.zds.is_some() { "LP29684-5" } else { "LP29708-2" },
                    "display": if compiled.zds.is_some() { "Radiology" } else { "Cardiology / Lab" }
                }]
            }],
            "code": {
                "coding": [{
                    "system": "http://loinc.org",
                    "code": compiled.service_code.as_deref().unwrap_or("11502-2"),
                    "display": compiled.service_display.as_deref().unwrap_or("Diagnostic Report")
                }]
            },
            "subject": {
                "reference": patient_full_url
            },
            "result": observation_refs
        });

        if let Some(dt) = &compiled.message_datetime {
            diag_report["effectiveDateTime"] = json!(dt);
            diag_report["issued"] = json!(dt);
        }

        if let Some(zds) = &compiled.zds {
            if let Some(modality) = &zds.modality {
                diag_report["conclusion"] = json!(format!(
                    "Imaging Study UID {} (Modality: {})",
                    zds.study_instance_uid, modality
                ));
            }
        }

        if !doc_refs.is_empty() {
            diag_report["extension"] = json!([{
                "url": "http://hl7.org/fhir/StructureDefinition/diagnosticReport-extends",
                "valueReference": doc_refs[0]
            }]);
        }

        entries.push(json!({
            "fullUrl": report_full_url,
            "resource": diag_report,
            "request": {
                "method": "PUT",
                "url": format!("DiagnosticReport?identifier={}|{}", dialect.observation_identifier_system, report_id)
            }
        }));
    }

    json!({
        "resourceType": "Bundle",
        "type": "transaction",
        "timestamp": compiled.message_datetime,
        "entry": entries
    })
}

/// Builds a headless Da Vinci PAS 2.0.1 `Claim/$submit` collection Bundle from `ORM^O01` + `IN1` + `DG1` + `ZPA`.
pub fn emit_davinci_pas_submit_bundle(
    compiled: &CompiledMessage,
    dialect: &CompiledDialect,
) -> Result<Value, EmitError> {
    let ins = compiled
        .insurance
        .as_ref()
        .ok_or_else(|| EmitError::MissingPasData("IN1 insurance segment".into()))?;
    let zpa = compiled
        .zpa
        .as_ref()
        .ok_or_else(|| EmitError::MissingPasData("ZPA prior authorization segment".into()))?;

    let primary_id = compiled.patient.identifiers.first();
    let patient_urn = deterministic_urn_uuid(&format!(
        "pas-patient:{}",
        primary_id.map(|i| i.value.as_str()).unwrap_or(&compiled.message_control_id)
    ));
    let payer_urn = deterministic_urn_uuid(&format!("pas-payer:{}", ins.payer_id));
    let provider_npi = if zpa.ordering_npi.is_empty() {
        dialect.organization_npi.as_str()
    } else {
        zpa.ordering_npi.as_str()
    };
    let provider_urn = deterministic_urn_uuid(&format!("pas-provider:{}", provider_npi));
    let coverage_urn = deterministic_urn_uuid(&format!("pas-coverage:{}:{}", ins.payer_id, ins.subscriber_id));
    let claim_urn = deterministic_urn_uuid(&format!("pas-claim:{}", compiled.message_control_id));

    let cpt_code = if !zpa.procedure_cpt.is_empty() {
        zpa.procedure_cpt.as_str()
    } else {
        compiled
            .service_code
            .as_deref()
            .ok_or_else(|| EmitError::MissingPasData("CPT code in ZPA-6 or OBR-4".into()))?
    };

    let created_ts = compiled
        .message_datetime
        .clone()
        .unwrap_or_else(|| chrono::Utc::now().to_rfc3339());

    let mut claim_diagnoses = Vec::new();
    for (idx, dg) in compiled.diagnoses.iter().enumerate() {
        claim_diagnoses.push(json!({
            "sequence": idx + 1,
            "diagnosisCodeableConcept": {
                "coding": [{
                    "system": dg.system,
                    "code": dg.code,
                    "display": dg.display
                }]
            }
        }));
    }

    let mut item = json!({
        "sequence": 1,
        "extension": [
            {
                "url": "http://hl7.org/fhir/us/davinci-pas/StructureDefinition/extension-certificationType",
                "valueCodeableConcept": {
                    "coding": [{
                        "system": "https://codesystem.x12.org/005010/1322",
                        "code": zpa.certification_type
                    }]
                }
            },
            {
                "url": "http://hl7.org/fhir/us/davinci-pas/StructureDefinition/extension-requestedService",
                "valueReference": {
                    "display": compiled.service_display.as_deref().unwrap_or(cpt_code)
                }
            }
        ],
        "productOrService": {
            "coding": [{
                "system": "http://www.ama-assn.org/go/cpt",
                "code": cpt_code,
                "display": compiled.service_display.as_deref().unwrap_or(cpt_code)
            }]
        }
    });

    if let (Some(start), Some(end)) = (&zpa.service_start, &zpa.service_end) {
        item["servicedPeriod"] = json!({
            "start": start,
            "end": end
        });
    } else if let Some(start) = &zpa.service_start {
        item["servicedDate"] = json!(start);
    }

    let claim_resource = json!({
        "resourceType": "Claim",
        "meta": {
            "profile": ["http://hl7.org/fhir/us/davinci-pas/StructureDefinition/profile-claim"]
        },
        "identifier": [{
            "system": format!("urn:hl7pipe:pas:{}", dialect.pipeline_name),
            "value": compiled.placer_order_number.as_deref().unwrap_or(&compiled.message_control_id)
        }],
        "status": "active",
        "type": {
            "coding": [{
                "system": "http://terminology.hl7.org/CodeSystem/claim-type",
                "code": "professional"
            }]
        },
        "use": "preauthorization",
        "patient": { "reference": patient_urn },
        "created": created_ts,
        "insurer": { "reference": payer_urn },
        "provider": { "reference": provider_urn },
        "priority": {
            "coding": [{
                "system": "http://terminology.hl7.org/CodeSystem/processpriority",
                "code": zpa.urgency
            }]
        },
        "diagnosis": claim_diagnoses,
        "insurance": [{
            "sequence": 1,
            "focal": true,
            "coverage": { "reference": coverage_urn }
        }],
        "item": [item]
    });

    let patient_resource = json!({
        "resourceType": "Patient",
        "meta": {
            "profile": ["http://hl7.org/fhir/us/davinci-pas/StructureDefinition/profile-beneficiary"]
        },
        "identifier": compiled.patient.identifiers.iter().map(|i| json!({
            "system": i.system,
            "value": i.value
        })).collect::<Vec<_>>(),
        "name": [{
            "family": compiled.patient.family_name,
            "given": compiled.patient.given_names
        }],
        "gender": compiled.patient.gender,
        "birthDate": compiled.patient.birth_date
    });

    let payer_org = json!({
        "resourceType": "Organization",
        "meta": {
            "profile": ["http://hl7.org/fhir/us/davinci-pas/StructureDefinition/profile-insurer"]
        },
        "identifier": [{
            "system": "http://hl7.org/fhir/sid/us-npi",
            "value": if !zpa.payer_id.is_empty() { &zpa.payer_id } else { &ins.payer_id }
        }],
        "active": true,
        "name": if ins.payer_name.is_empty() { "Payer Organization" } else { &ins.payer_name }
    });

    let provider_org = json!({
        "resourceType": "Organization",
        "meta": {
            "profile": ["http://hl7.org/fhir/us/davinci-pas/StructureDefinition/profile-requestor"]
        },
        "identifier": [{
            "system": "http://hl7.org/fhir/sid/us-npi",
            "value": provider_npi
        }],
        "active": true,
        "name": dialect.organization_name
    });

    let coverage_resource = json!({
        "resourceType": "Coverage",
        "meta": {
            "profile": ["http://hl7.org/fhir/us/davinci-pas/StructureDefinition/profile-coverage"]
        },
        "status": "active",
        "subscriberId": ins.subscriber_id,
        "beneficiary": { "reference": patient_urn },
        "payor": [{ "reference": payer_urn }],
        "class": ins.group_number.as_ref().map(|g| json!([{
            "type": {
                "coding": [{
                    "system": "http://terminology.hl7.org/CodeSystem/coverage-class",
                    "code": "group"
                }]
            },
            "value": g
        }]))
    });

    Ok(json!({
        "resourceType": "Bundle",
        "meta": {
            "profile": ["http://hl7.org/fhir/us/davinci-pas/StructureDefinition/profile-pas-request-bundle"]
        },
        "identifier": {
            "system": format!("urn:hl7pipe:pas-bundle:{}", dialect.pipeline_name),
            "value": compiled.message_control_id
        },
        "type": "collection",
        "timestamp": created_ts,
        "entry": [
            { "fullUrl": claim_urn, "resource": claim_resource },
            { "fullUrl": patient_urn, "resource": patient_resource },
            { "fullUrl": payer_urn, "resource": payer_org },
            { "fullUrl": provider_urn, "resource": provider_org },
            { "fullUrl": coverage_urn, "resource": coverage_resource }
        ]
    }))
}

/// Builds a Da Vinci PAS 2.0.1 `Claim/$inquire` collection Bundle for polling pended prior authorizations.
pub fn build_pas_inquire_bundle(
    patient_mrn_system: &str,
    patient_mrn_value: &str,
    payer_id: &str,
    provider_npi: &str,
    preauth_ref: &str,
    trace_number: &str,
) -> Value {
    let now = chrono::Utc::now().to_rfc3339();
    let claim_urn = deterministic_urn_uuid(&format!("pas-inquire-claim:{}", trace_number));
    let patient_urn = deterministic_urn_uuid(&format!("pas-inquire-patient:{}", patient_mrn_value));
    let payer_urn = deterministic_urn_uuid(&format!("pas-inquire-payer:{}", payer_id));
    let provider_urn = deterministic_urn_uuid(&format!("pas-inquire-provider:{}", provider_npi));

    json!({
        "resourceType": "Bundle",
        "meta": {
            "profile": ["http://hl7.org/fhir/us/davinci-pas/StructureDefinition/profile-pas-inquiry-request-bundle"]
        },
        "identifier": {
            "system": "urn:hl7pipe:pas-inquire",
            "value": trace_number
        },
        "type": "collection",
        "timestamp": now,
        "entry": [
            {
                "fullUrl": claim_urn,
                "resource": {
                    "resourceType": "Claim",
                    "meta": {
                        "profile": ["http://hl7.org/fhir/us/davinci-pas/StructureDefinition/profile-claim-inquiry"]
                    },
                    "identifier": [{
                        "system": "urn:hl7pipe:pas-preauth",
                        "value": preauth_ref
                    }],
                    "status": "active",
                    "type": {
                        "coding": [{
                            "system": "http://terminology.hl7.org/CodeSystem/claim-type",
                            "code": "professional"
                        }]
                    },
                    "use": "preauthorization",
                    "patient": { "reference": patient_urn },
                    "created": now,
                    "insurer": { "reference": payer_urn },
                    "provider": { "reference": provider_urn },
                    "priority": {
                        "coding": [{
                            "system": "http://terminology.hl7.org/CodeSystem/processpriority",
                            "code": "normal"
                        }]
                    }
                }
            },
            {
                "fullUrl": patient_urn,
                "resource": {
                    "resourceType": "Patient",
                    "identifier": [{
                        "system": patient_mrn_system,
                        "value": patient_mrn_value
                    }]
                }
            },
            {
                "fullUrl": payer_urn,
                "resource": {
                    "resourceType": "Organization",
                    "identifier": [{
                        "system": "http://hl7.org/fhir/sid/us-npi",
                        "value": payer_id
                    }]
                }
            },
            {
                "fullUrl": provider_urn,
                "resource": {
                    "resourceType": "Organization",
                    "identifier": [{
                        "system": "http://hl7.org/fhir/sid/us-npi",
                        "value": provider_npi
                    }]
                }
            }
        ]
    })
}

/// Validates a generated FHIR R4 Bundle against US Core 6.1.0 Must-Support and structural constraints.
pub fn validate_us_core_610(bundle: &Value) -> ValidationReport {
    let mut errors = Vec::new();
    let mut warnings = Vec::new();

    if bundle.get("resourceType").and_then(|v| v.as_str()) != Some("Bundle") {
        errors.push("Root resourceType must be 'Bundle'".into());
    }

    let entries = match bundle.get("entry").and_then(|v| v.as_array()) {
        Some(arr) if !arr.is_empty() => arr,
        _ => {
            errors.push("Bundle must contain at least one entry".into());
            return ValidationReport {
                valid: false,
                profile: "US Core 6.1.0".into(),
                errors,
                warnings,
            };
        }
    };

    let mut has_patient = false;
    for (idx, entry) in entries.iter().enumerate() {
        let Some(res) = entry.get("resource") else {
            errors.push(format!("Entry[{}] missing resource", idx));
            continue;
        };
        let rtype = res.get("resourceType").and_then(|v| v.as_str()).unwrap_or("");
        match rtype {
            "Patient" => {
                has_patient = true;
                let active = res.get("active").and_then(|v| v.as_bool()).unwrap_or(true);
                if res.get("identifier").and_then(|v| v.as_array()).map(|a| a.is_empty()).unwrap_or(true) {
                    errors.push(format!("Patient[{}] missing required US Core identifier", idx));
                }
                if active {
                    if let Some(g) = res.get("gender").and_then(|v| v.as_str()) {
                        if !matches!(g, "male" | "female" | "other" | "unknown") {
                            errors.push(format!("Patient[{}] invalid US Core gender '{}'", idx, g));
                        }
                    } else {
                        errors.push(format!("Patient[{}] missing required US Core gender", idx));
                    }
                    if res.get("birthDate").is_none() {
                        warnings.push(format!("Patient[{}] missing birthDate (Must-Support)", idx));
                    }
                }
            }
            "Observation" => {
                if res.get("status").and_then(|v| v.as_str()).is_none() {
                    errors.push(format!("Observation[{}] missing required status", idx));
                }
                if res.get("code").is_none() {
                    errors.push(format!("Observation[{}] missing required code", idx));
                }
                if res.get("subject").is_none() {
                    errors.push(format!("Observation[{}] missing required subject reference", idx));
                }
            }
            "DocumentReference" => {
                if res.get("content").and_then(|v| v.as_array()).map(|a| a.is_empty()).unwrap_or(true) {
                    errors.push(format!("DocumentReference[{}] missing content attachment", idx));
                }
            }
            _ => {}
        }
    }

    if !has_patient {
        errors.push("US Core transaction Bundle must include a Patient resource".into());
    }

    ValidationReport {
        valid: errors.is_empty(),
        profile: "US Core 6.1.0".into(),
        errors,
        warnings,
    }
}
