
const SAMPLES = {
  pas: `MSH|^~\\&|RIS_ORD|MIDTOWN_IMG|HL7PIPE|PAS_GW|20261212090000||ORM^O01^ORM_O01|MSG-PAS-2027|P|2.5.1||||||UNICODE UTF-8
PID|1||MRN776655^^^IMG_MRN^MR||SMITH^ROBERT^A||19721103|M||2054-5^Black or African American^CDCREC
ORC|NW|PLC-7001|FIL-7001
OBR|1|PLC-7001|FIL-7001|72148^MRI LUMBAR SPINE W/O CONTRAST^CPT|||20261212090000
DG1|1|I10|M54.16^Radiculopathy, lumbar region^I10
IN1|1|PPO-GOLD|9988776655|ACME HEALTH PLAN||||GRP-4421||||||||||||||||||||||||||||SUB-88990011
ZPA|PREAUTH|I|stat|20270104|20270118|72148|1982736450|9988776655`,

  lab_corr: `MSH|^~\\&|LIS_APP|REF_LAB_EAST|HL7PIPE|FHIR_GW|20261212101500||ORU^R01^ORU_R01|MSG-CORR-882|P|2.5.1||||||UNICODE UTF-8
PID|1||MRN998877^^^IMG_MRN^MR~EMPI554433^^^HOSP_EMPI^PI||DOE^JANE^M||19840519|F||2106-3^White^CDCREC
OBR|1|PLC-5001|FIL-9001|24323-8^Comprehensive metabolic panel^LN|||20261212094500
OBX|1|NM|LAB_CREAT^Serum Creatinine^LOCAL||1.42|mg/dL|||||C|||20261212101000
OBX|2|NM|LAB_EGFR^eGFR^LOCAL||48|mL/min/{1.73_m2}|||||C|||20261212101000
OBX|3|FT|CUSTOM_UNMAPPED_NOTE^Pathologist Addendum^LOCAL||Corrected hemolysis factor.\\.br\\Verified on repeat aliquot.||||||C|||20261212101200`,

  test_trap: `MSH|^~\\&|RIS_STAGING|MIDTOWN_IMG|HL7PIPE|FHIR_GW|20261212110500||ORU^R01^ORU_R01|MSG-TEST-TRAP-99|T|2.5.1||||||UNICODE UTF-8
PID|1||TEST-0001^^^IMG_MRN^MR||TESTPATIENT^QA||19900101|U
OBR|1|TST-1|TST-1|70553^MRI BRAIN^CPT|||20261212110000
OBX|1|FT|RAD_IMPRESSION^Impression^LOCAL||Staging smoke test — must NEVER pollute production FHIR.||||||F`,

  adt_a01: `MSH|^~\\&|ADT_REG|MIDTOWN_IMG|HL7PIPE|FHIR_GW|20261212113000||ADT^A01^ADT_A01|MSG-ADT-404|P|2.5.1||||||UNICODE UTF-8
PID|1||MRN334455^^^IMG_MRN^MR||GARCIA^MARIA^L||19790822|F||2106-3^White^CDCREC
PV1|1|O|RAD-SUITE-2^^^MIDTOWN_IMG||||1982736450^PATEL^ANITA^^^DR`
};

const SAMPLE_MIRTH_XML = `<channel version="4.5.2">
  <id>a1b2c3d4-e5f6-4789-a012-3456789abcde</id>
  <name>Midtown RIS ORU-ORM to FHIR R4</name>
  <description>Legacy Mirth Connect v4.5.2 MLLP listener (EOL / CISA ICSMA-26-253-01)</description>
  <sourceConnector version="4.5.2">
    <properties class="com.mirth.connect.connectors.tcp.TcpReceiverProperties" version="4.5.2">
      <listenerConnectorProperties version="4.5.2">
        <host>0.0.0.0</host>
        <port>6661</port>
      </listenerConnectorProperties>
    </properties>
    <transformer version="4.5.2">
      <elements>
        <com.mirth.connect.plugins.javascriptstep.JavaScriptStep version="4.5.2">
          <name>Normalize PID-3 MRN &amp; ZPA Prior Auth</name>
        </com.mirth.connect.plugins.javascriptstep.JavaScriptStep>
      </elements>
    </transformer>
    <filter version="4.5.2">
      <elements>
        <com.mirth.connect.plugins.rulebuilder.RuleBuilderRule version="4.5.2">
          <name>Accept ORU^R01, ORM^O01, and ADT^A40</name>
          <values>
            <string>ORU^R01</string>
            <string>ORM^O01</string>
            <string>ADT^A40</string>
          </values>
        </com.mirth.connect.plugins.rulebuilder.RuleBuilderRule>
      </elements>
    </filter>
  </sourceConnector>
  <destinationConnectors>
    <connector version="4.5.2">
      <name>US Core 6.1.0 FHIR R4</name>
      <properties class="com.mirth.connect.connectors.http.HttpDispatcherProperties">
        <host>https://fhir.midtown-imaging.example/r4</host>
      </properties>
    </connector>
    <connector version="4.5.2">
      <name>Da Vinci PAS Submit (CMS-0057-F)</name>
      <properties class="com.mirth.connect.connectors.http.HttpDispatcherProperties">
        <host>https://payer-pas.example/r4/Claim/$submit</host>
      </properties>
    </connector>
  </destinationConnectors>
</channel>`;

const LOINC_CROSSWALK = {
  RAD_DOSE_DLP: { code: "72230-6", display: "CT Dose Length Product Total", unit: "mGy.cm" },
  RAD_IMPRESSION: { code: "19005-8", display: "Radiology Imaging study Impression" },
  RAD_PDF_REPORT: { code: "18748-4", display: "Diagnostic imaging study" },
  LAB_CREAT: { code: "2160-0", display: "Creatinine [Mass/volume] in Serum or Plasma", unit: "mg/dL" },
  LAB_EGFR: { code: "62238-1", display: "Glomerular filtration rate/1.73 sq M.predicted", unit: "mL/min/{1.73_m2}" }
};

const OID_REGISTRY = {
  IMG_MRN: "urn:oid:2.16.840.1.113883.3.7890.1",
  HOSP_EMPI: "urn:oid:2.16.840.1.113883.3.7890.2"
};

const OBS_ID_SYSTEM = "urn:oid:2.16.840.1.113883.3.7890.10";

function normalizeDate(raw) {
  const digits = (raw || "").replace(/\D/g, "");
  return digits.length >= 8 ? `${digits.slice(0, 4)}-${digits.slice(4, 6)}-${digits.slice(6, 8)}` : undefined;
}

function normalizeGender(raw) {
  const v = (raw || "").trim().toUpperCase();
  if (v === "M") return "male";
  if (v === "F") return "female";
  if (v === "O" || v === "A" || v === "N") return "other";
  return "unknown";
}

function normalizeRaceExtension(pid10, compSep) {
  if (!pid10) return undefined;
  const parts = pid10.split(compSep);
  const code = (parts[0] || "").trim().toUpperCase();
  const map = {
    "2106-3": ["2106-3", "White"],
    "2054-5": ["2054-5", "Black or African American"],
    "2028-9": ["2028-9", "Asian"],
    "1002-5": ["1002-5", "American Indian or Alaska Native"],
    "2076-8": ["2076-8", "Native Hawaiian or Other Pacific Islander"]
  };
  const [omb, disp] = map[code] || ["UNK", "Unknown"];
  return {
    url: "http://hl7.org/fhir/us/core/StructureDefinition/us-core-race",
    extension: [
      {
        url: "ombCategory",
        valueCoding: {
          system: omb === "UNK" ? "http://terminology.hl7.org/CodeSystem/v3-NullFlavor" : "urn:oid:2.16.840.1.113883.6.238",
          code: omb,
          display: disp
        }
      },
      { url: "text", valueString: parts[1] || disp }
    ]
  };
}

function validateCptFormat(code) {
  return /^(\d{5}|\d{4}[A-Z]|[A-V]\d{4})$/.test((code || "").trim());
}

function buildMllpAck(msh, delims, code, reason) {
  const f = delims.field;
  const enc = `${delims.comp}${delims.rep}${delims.esc}${delims.sub}`;
  const ts = new Date().toISOString().replace(/[-:TZ.]/g, "").slice(0, 14);
  const sendApp = msh.get(3) || "UPSTREAM";
  const sendFac = msh.get(4) || "FACILITY";
  const recvApp = msh.get(5) || "HL7PIPE";
  const recvFac = msh.get(6) || "LOCAL";
  const ctrlId = msh.get(10) || "0";
  const procId = (msh.get(11) || "P").split(delims.comp)[0];
  const ver = msh.get(12) || "2.5.1";
  return `<VT 0x0B>MSH${f}${enc}${f}${recvApp}${f}${recvFac}${f}${sendApp}${f}${sendFac}${f}${ts}${f}${f}ACK${delims.comp}${msh.get(9).split(delims.comp)[1] || ""}${f}ACK-${ctrlId}${f}${procId}${f}${ver}\nMSA${f}${code}${f}${ctrlId}${f}${reason}<FS 0x1C><CR 0x0D>`;
}

function parseHl7Workbench(rawText) {
  const lines = rawText.split(/\r\n|\r|\n/).map(l => l.trim()).filter(Boolean);
  if (!lines.length || !lines[0].startsWith("MSH")) {
    throw new Error("HL7v2 message must begin with an MSH segment.");
  }
  const fieldSep = lines[0][3] || "|";
  const mshParts = lines[0].split(fieldSep);
  const encStr = mshParts[1] || "^~\\&";
  if (encStr.length < 4) {
    throw new Error("MSH-2 encoding characters must contain at least 4 characters.");
  }
  const delims = {
    field: fieldSep,
    comp: encStr[0],
    rep: encStr[1],
    esc: encStr[2],
    sub: encStr[3]
  };

  const segments = lines.map(line => {
    const parts = line.split(fieldSep);
    const name = parts[0];
    return {
      name,
      parts,
      get(idx) {
        if (name === "MSH") return idx === 1 ? fieldSep : (parts[idx - 1] || "");
        return parts[idx] || "";
      }
    };
  });

  const msh = segments[0];
  const msh9Parts = msh.get(9).split(delims.comp);
  const msgType = msh9Parts.length >= 2 ? `${msh9Parts[0]}^${msh9Parts[1]}` : msh9Parts[0];
  const msh10 = msh.get(10);
  const msh11 = msh.get(11).split(delims.comp)[0];
  const warnings = [];

  if (msh11 !== "P") {
    const reason = `Production gate rejected MSH-11='${msh11}' (expected 'P') — quarantined before WAL`;
    return {
      segmentCount: segments.length,
      msgType,
      msh10,
      msh11,
      ackCode: "AR",
      profile: "Production Gate Quarantine (AR)",
      ackText: buildMllpAck(msh, delims, "AR", reason),
      warnings: [{ level: "danger", text: reason }],
      bundle: {
        status: "QUARANTINED_AR",
        msh11,
        messageControlId: msh10,
        explanation: "hl7pipe Stage 1 MLLP production gate blocks non-production (MSH-11 != P) traffic before WAL persistence or FHIR emission."
      }
    };
  }

  const pid = segments.find(s => s.name === "PID");
  const obr = segments.find(s => s.name === "OBR");
  const pv1 = segments.find(s => s.name === "PV1");
  const in1 = segments.find(s => s.name === "IN1");
  const dg1s = segments.filter(s => s.name === "DG1");
  const obxs = segments.filter(s => s.name === "OBX");
  const zpa = segments.find(s => s.name === "ZPA");
  const zds = segments.find(s => s.name === "ZDS");

  if (!pid) {
    warnings.push({ level: "danger", text: "Missing required PID segment for US Core 6.1.0 Patient resource." });
  }

  const pidIdentifiers = [];
  if (pid) {
    for (const rep of pid.get(3).split(delims.rep).filter(Boolean)) {
      const comps = rep.split(delims.comp);
      const val = comps[0] || "";
      const auth = (comps[3] || "").split(delims.sub)[0].trim();
      let sys = OID_REGISTRY[auth];
      if (!sys) {
        warnings.push({
          level: "warn",
          text: `Assigning authority '${auth || "(blank)"}' in PID-3 not found in site OID registry — falling back to default urn:oid.`
        });
        sys = "urn:oid:2.16.840.1.113883.3.7890.1";
      }
      pidIdentifiers.push({ system: sys, value: val });
    }
  }

  const nameParts = pid ? pid.get(5).split(delims.comp) : [];
  const patientUrn = `urn:uuid:patient-${(pidIdentifiers[0]?.value || msh10 || "anon").toLowerCase()}`;
  const raceExt = pid ? normalizeRaceExtension(pid.get(10), delims.comp) : undefined;

  // Da Vinci PAS 2.0.1 Claim/$submit path
  if (msgType === "ORM^O01" && zpa && in1) {
    const cpt = zpa.get(6) || (obr ? obr.get(4).split(delims.comp)[0] : "");
    if (!validateCptFormat(cpt)) {
      warnings.push({ level: "danger", text: `CPT code '${cpt}' failed format validation (expected 5-character CPT/HCPCS).` });
    }
    const bundle = {
      resourceType: "Bundle",
      meta: { profile: ["http://hl7.org/fhir/us/davinci-pas/StructureDefinition/profile-pas-request-bundle"] },
      type: "collection",
      entry: [
        {
          fullUrl: `urn:uuid:claim-${msh10.toLowerCase()}`,
          resource: {
            resourceType: "Claim",
            meta: { profile: ["http://hl7.org/fhir/us/davinci-pas/StructureDefinition/profile-claim"] },
            status: "active",
            use: "preauthorization",
            patient: { reference: patientUrn },
            priority: { coding: [{ system: "http://terminology.hl7.org/CodeSystem/processpriority", code: zpa.get(3) || "normal" }] },
            diagnosis: dg1s.map((d, i) => {
              const dc = d.get(3).split(delims.comp);
              return { sequence: i + 1, diagnosisCodeableConcept: { coding: [{ system: "http://hl7.org/fhir/sid/icd-10-cm", code: dc[0], display: dc[1] || dc[0] }] } };
            }),
            item: [{
              sequence: 1,
              extension: [{
                url: "http://hl7.org/fhir/us/davinci-pas/StructureDefinition/extension-certificationType",
                valueCodeableConcept: { coding: [{ system: "https://codesystem.x12.org/005010/1322", code: zpa.get(2) || "I" }] }
              }],
              productOrService: { coding: [{ system: "http://www.ama-assn.org/go/cpt", code: cpt }] },
              servicedPeriod: { start: normalizeDate(zpa.get(4)), end: normalizeDate(zpa.get(5)) }
            }]
          }
        },
        {
          fullUrl: patientUrn,
          resource: {
            resourceType: "Patient",
            meta: { profile: ["http://hl7.org/fhir/us/davinci-pas/StructureDefinition/profile-beneficiary"] },
            identifier: pidIdentifiers,
            name: [{ family: nameParts[0] || "", given: nameParts.slice(1, 3).filter(Boolean) }],
            gender: pid ? normalizeGender(pid.get(8)) : "unknown",
            birthDate: pid ? normalizeDate(pid.get(7)) : undefined
          }
        },
        {
          fullUrl: `urn:uuid:coverage-${in1.get(3) || "payer"}`,
          resource: {
            resourceType: "Coverage",
            meta: { profile: ["http://hl7.org/fhir/us/davinci-pas/StructureDefinition/profile-coverage"] },
            status: "active",
            subscriberId: in1.get(36) || in1.get(49),
            beneficiary: { reference: patientUrn }
          }
        }
      ]
    };
    return {
      segmentCount: segments.length,
      msgType,
      msh10,
      msh11,
      ackCode: "AA",
      profile: "Da Vinci PAS 2.0.1 Claim/$submit",
      ackText: buildMllpAck(msh, delims, "AA", "Committed to AES-256-GCM WAL (fdatasync OK) -> PAS Claim/$submit"),
      warnings,
      bundle
    };
  }

  // US Core 6.1.0 Transaction Bundle
  const entries = [];
  const patientRes = {
    resourceType: "Patient",
    meta: { profile: ["http://hl7.org/fhir/us/core/StructureDefinition/us-core-patient"] },
    active: true,
    identifier: pidIdentifiers,
    name: [{ use: "official", family: nameParts[0] || "", given: nameParts.slice(1, 3).filter(Boolean) }],
    gender: pid ? normalizeGender(pid.get(8)) : "unknown",
    birthDate: pid ? normalizeDate(pid.get(7)) : undefined
  };
  if (raceExt) patientRes.extension = [raceExt];

  entries.push({
    fullUrl: patientUrn,
    resource: patientRes,
    request: {
      method: "PUT",
      url: pidIdentifiers[0] ? `Patient?identifier=${pidIdentifiers[0].system}|${pidIdentifiers[0].value}` : "Patient"
    }
  });

  if (msgType === "ADT^A01" && pv1) {
    entries.push({
      fullUrl: `urn:uuid:encounter-${msh10.toLowerCase()}`,
      resource: {
        resourceType: "Encounter",
        meta: { profile: ["http://hl7.org/fhir/us/core/StructureDefinition/us-core-encounter"] },
        status: "in-progress",
        class: { system: "http://terminology.hl7.org/CodeSystem/v3-ActCode", code: pv1.get(2) || "AMB" },
        subject: { reference: patientUrn },
        location: pv1.get(3) ? [{ location: { display: pv1.get(3).split(delims.comp)[0] } }] : undefined
      },
      request: { method: "PUT", url: `Encounter?identifier=${OBS_ID_SYSTEM}|${msh10}` }
    });
  }

  const orderAnchor = (obr && (obr.get(3) || obr.get(2))) || msh10;
  for (const obx of obxs) {
    const setId = obx.get(1) || "1";
    const vtype = obx.get(2).toUpperCase();
    const obx3 = obx.get(3).split(delims.comp);
    const localCode = obx3[0] || "";
    const obx3Sys = (obx3[2] || "").toUpperCase();
    const obx11 = obx.get(11).toUpperCase();
    const status = obx11 === "C" ? "corrected" : obx11 === "A" ? "amended" : obx11 === "P" ? "preliminary" : "final";
    const obsId = `${orderAnchor}-${setId}-${localCode}`;

    let codeSystem = "http://loinc.org";
    let code = localCode;
    let display = obx3[1] || localCode;
    let ucumUnit = obx.get(6);

    if (obx3Sys !== "LN" && obx3Sys !== "LOINC") {
      const mapped = LOINC_CROSSWALK[localCode];
      if (mapped) {
        code = mapped.code;
        display = mapped.display;
        ucumUnit = mapped.unit || ucumUnit;
      } else {
        codeSystem = "urn:local:unmapped";
        warnings.push({
          level: "warn",
          text: `Missing LOINC crosswalk for OBX-${setId} local code '${localCode}'. In production, unmapped_obx_policy=quarantine_ar returns MLLP AR.`
        });
      }
    }

    if (vtype === "ED") {
      const ed = obx.get(5).split(delims.comp);
      entries.push({
        fullUrl: `urn:uuid:docref-${obsId.toLowerCase()}`,
        resource: {
          resourceType: "DocumentReference",
          meta: { profile: ["http://hl7.org/fhir/us/core/StructureDefinition/us-core-documentreference"] },
          status: "current",
          subject: { reference: patientUrn },
          content: [{ attachment: { contentType: `${(ed[1] || "application").toLowerCase()}/${(ed[2] || "pdf").toLowerCase()}`, data: ed[4] || "" } }]
        },
        request: { method: "PUT", url: `DocumentReference?identifier=${OBS_ID_SYSTEM}|${obsId}` }
      });
    } else {
      const obsRes = {
        resourceType: "Observation",
        meta: { profile: ["http://hl7.org/fhir/us/core/StructureDefinition/us-core-observation-lab"] },
        identifier: [{ system: OBS_ID_SYSTEM, value: obsId }],
        status,
        code: { coding: [{ system: codeSystem, code, display }], text: display },
        subject: { reference: patientUrn }
      };
      if (vtype === "NM") {
        obsRes.valueQuantity = { value: parseFloat(obx.get(5)), unit: ucumUnit || "1", system: "http://unitsofmeasure.org", code: ucumUnit || "1" };
      } else {
        obsRes.valueString = obx.get(5).split(`${delims.esc}.br${delims.esc}`).join("\n");
      }
      entries.push({
        fullUrl: `urn:uuid:obs-${obsId.toLowerCase()}`,
        resource: obsRes,
        request: { method: "PUT", url: `Observation?identifier=${OBS_ID_SYSTEM}|${obsId}` }
      });
    }
  }

  if (zds) {
    entries.push({
      fullUrl: `urn:uuid:diagreport-${orderAnchor.toLowerCase()}`,
      resource: {
        resourceType: "DiagnosticReport",
        meta: { profile: ["http://hl7.org/fhir/us/core/StructureDefinition/us-core-diagnosticreport-note"] },
        status: "final",
        identifier: [{ system: "urn:dicom:uid", value: `urn:oid:${zds.get(1).split(delims.comp)[0]}` }],
        subject: { reference: patientUrn }
      },
      request: { method: "PUT", url: `DiagnosticReport?identifier=${OBS_ID_SYSTEM}|${orderAnchor}` }
    });
  }

  return {
    segmentCount: segments.length,
    msgType,
    msh10,
    msh11,
    ackCode: "AA",
    profile: "US Core 6.1.0 Transaction Bundle",
    ackText: buildMllpAck(msh, delims, "AA", "Committed to AES-256-GCM WAL (fdatasync OK)"),
    warnings,
    bundle: { resourceType: "Bundle", type: "transaction", entry: entries }
  };
}

function migrateMirthXml(xmlText) {
  const parser = new DOMParser();
  const doc = parser.parseFromString(xmlText, "application/xml");
  if (doc.documentElement.tagName !== "channel" || doc.doctype || doc.querySelector("parsererror")) {
    throw new Error("Invalid XML — upload a Mirth Connect v4.5.2 channel export (.xml).");
  }
  const channelName = doc.querySelector("channel > name")?.textContent?.trim() || "migrated-mirth-channel";
  const slug = channelName.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "") || "mirth-migrated";
  const host = doc.querySelector("sourceConnector listenerConnectorProperties host")?.textContent?.trim() || "0.0.0.0";
  const port = doc.querySelector("sourceConnector listenerConnectorProperties port")?.textContent?.trim() || "2575";

  const filters = new Set();
  doc.querySelectorAll("sourceConnector filter string").forEach(el => {
    const val = el.textContent.trim().toUpperCase();
    if (/^(ORU|ORM|ADT|SIU|MDM|DFT|VXU)\^[A-Z0-9]{3}$/.test(val)) filters.add(val);
  });

  const transformers = [];
  doc.querySelectorAll("transformer name").forEach(el => {
    const n = el.textContent.trim();
    if (n && !transformers.includes(n)) transformers.push(n);
  });

  const destinations = [];
  doc.querySelectorAll("destinationConnectors host, destinationConnectors url").forEach(el => {
    const u = el.textContent.trim();
    if (u.startsWith("http://") || u.startsWith("https://")) destinations.push(u);
  });

  const primaryFhir = destinations[0] || "https://fhir.example.org/r4";
  const pasUrl = destinations.find(u => u.includes("$submit") || u.toLowerCase().includes("pas"));

  const yaml = `# Migrated locally from Mirth Connect v4.5.2 channel: ${JSON.stringify(channelName)}
# Transformers detected: ${transformers.length ? JSON.stringify(transformers) : "none"}
pipeline_name: ${JSON.stringify(slug)}
timezone: America/New_York

mllp:
  bind_addr: ${JSON.stringify(host + ":" + port)}
  max_frame_bytes: 15728640
  idle_sec: 300
  frame_sec: 30
  ack_write_sec: 10
  production_gate: true
  dedup_ttl_hours: 72

wal:
  wal_path: "/var/lib/hl7pipe/${slug}.wal.enc"
  dlq_path: "/var/lib/hl7pipe/${slug}.dlq.enc"
  max_disk_mb: 512

dialect:
  default_mrn_oid: "urn:oid:2.16.840.1.113883.3.7890.1"
  observation_identifier_system: "urn:oid:2.16.840.1.113883.3.7890.10"
  loinc_crosswalk_csv: "loinc-crosswalk.csv"
  unmapped_obx_policy: quarantine_ar
  custom_z_segments: [ZDS, ZPA]
  allowed_message_types: [${Array.from(filters).join(", ")}]

fhir:
  base_url: ${JSON.stringify(primaryFhir)}${pasUrl ? `\n  pas_submit_url: ${JSON.stringify(pasUrl)}` : ""}
  metrics_bind_addr: "127.0.0.1:9108"
  smart_auth:
    client_id: "hl7pipe-${slug}"
    scope: "system/*.write system/Claim.write"
    algorithm: "RS384"
    private_key_env: "HL7PIPE_SMART_PRIVATE_KEY_PEM"
`;
  return { channelName, port, filterCount: filters.size, destCount: destinations.length, yaml };
}

function downloadBlob(filename, content, mimeType) {
  const blob = new Blob([content], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

const el = id => document.getElementById(id);
const input = el("input"), output = el("output"), sample = el("sample");
let xml = false, ack = false, selected = "pas", draft = SAMPLES.pas;
let channel = SAMPLE_MIRTH_XML, exportName, revision = 0;

function showStatus(message, warning = false) {
  el("status").textContent = message;
  el("status").classList.toggle("warn", warning);
}

function highlight(json) {
  const fragment = document.createDocumentFragment();
  for (const token of json.split(/("(?:[^"\\]|\\.)*":)/g)) {
    if (token.startsWith('"') && token.endsWith('":')) {
      const key = document.createElement("span");
      key.className = "key";
      key.textContent = token;
      fragment.append(key);
    } else fragment.append(token);
  }
  output.replaceChildren(fragment);
}

function addJump(rail, label, jump) {
  const button = document.createElement("button");
  button.textContent = label;
  button.onclick = () => {
    for (const item of rail.children) item.setAttribute("aria-pressed", item === button);
    jump();
  };
  rail.append(button);
}

function indexMessage() {
  const source = el("segments");
  const target = el("resources");
  source.replaceChildren();
  target.replaceChildren();
  if (el("save").disabled) return;
  if (xml) {
    source.textContent = "Mirth Connect · XML";
    target.textContent = "Draft configuration · YAML";
    return;
  }
  let count = 0;
  for (const match of input.value.matchAll(/^[^\r\n]+/gm)) {
    if (++count > 100) break;
    addJump(source, match[0].trim().slice(0, 3), () => {
      input.focus({preventScroll:true});
      input.setSelectionRange(match.index, match.index + match[0].length);
    });
  }
  if (ack) {
    target.textContent = "Simulated acknowledgement";
    return;
  }
  const entries = JSON.parse(output.textContent).entry || [];
  const keys = Array.from(output.querySelectorAll(".key")).filter(node =>
    node.textContent === '"resourceType":').slice(1);
  entries.slice(0, 100).forEach(({resource}, i) => {
    if (!keys[i]) return;
    addJump(target, resource.resourceType, () => {
      output.scrollTop += keys[i].getBoundingClientRect().top - output.getBoundingClientRect().top - 24;
      const range = document.createRange();
      range.selectNodeContents(keys[i]);
      const selection = window.getSelection();
      selection.removeAllRanges();
      selection.addRange(range);
    });
  });
  if (!entries.length) target.textContent = "No resources generated";
}

function render() {
  updatePreview();
  indexMessage();
}

function updatePreview() {
  revision++;
  el("copy").disabled = el("save").disabled = true;
  el("copy").textContent = "Copy";
  el("stats").textContent = el("info").textContent = el("result").textContent = "";
  el("result").classList.remove("warn");
  output.textContent = "";
  output.scrollTop = 0;
  el("bundle").setAttribute("aria-pressed", !ack);
  el("ack").setAttribute("aria-pressed", ack);
  if (!input.value.trim()) return showStatus("Open a file, paste synthetic data or reset the sample.");
  try {
    if (input.value.length > 262144) throw Error("Preview limit exceeded. Use a smaller sample.");
    if (xml) {
      if (/<!DOCTYPE/i.test(input.value)) throw Error("Use a channel export without a document type declaration.");
      const r = migrateMirthXml(input.value);
      output.textContent = r.yaml;
      el("stats").textContent = r.destCount + " destinations detected";
      el("info").textContent = r.channelName;
      el("result").textContent = "Port " + r.port + " · " + r.filterCount + " filters";
      exportName = "hl7pipe-draft.yaml";
      showStatus("Draft only. Verify endpoints and filters. Transformer scripts are not converted.");
    } else {
      const r = parseHl7Workbench(input.value);
      if (!r.msgType || !r.msh10 || !r.msh11) throw Error("Check MSH-9, MSH-10 and MSH-11.");
      if (ack) output.textContent = r.ackText;
      else highlight(JSON.stringify(r.bundle, null, 2));
      exportName = ack ? "ack-preview.txt" : "hl7pipe-preview.json";
      el("stats").textContent = r.segmentCount + " segments · " + (r.bundle.entry?.length || 0) + " resources";
      el("info").textContent = [r.msgType, r.msh10, "MSH-11 " + r.msh11].join(" · ");
      el("result").textContent = "ACK " + r.ackCode + " · " + r.profile;
      el("result").classList.toggle("warn", r.ackCode !== "AA");
      showStatus(r.warnings.map(w => w.text).join("\n") || "✓ No preview warnings. ACK is simulated.", !!r.warnings.length);
    }
    el("save").disabled = el("copy").disabled = false;
  } catch (error) {
    showStatus(error.message, true);
  }
}

function switchMode(next) {
  if (next === xml) return;
  if (xml) channel = input.value;
  else draft = input.value;
  xml = next;
  ack = false;
  el("work").setAttribute("aria-pressed", !xml);
  el("migration").setAttribute("aria-pressed", xml);
  sample.hidden = document.querySelector("label").hidden = el("ack").hidden = xml;
  el("title").textContent = xml ? "Mirth migration" : "Message workbench";
  el("description").textContent = xml ? "Turn a Mirth Connect channel export into draft YAML." : "Explore how an HL7v2 message maps to FHIR R4.";
  el("source").textContent = xml ? "Channel XML" : "HL7v2 input";
  el("bundle").textContent = xml ? "YAML" : "FHIR JSON";
  input.value = xml ? channel : draft;
  render();
}

el("work").onclick = () => switchMode(false);
el("migration").onclick = () => switchMode(true);
el("theme").onclick = e => {
  e.currentTarget.lastChild.textContent = document.documentElement.classList.toggle("dark") ? "Light mode" : "Dark mode";
};
el("ack").onclick = () => { ack = true; render(); };
el("bundle").onclick = () => { ack = false; render(); };
el("reload").onclick = () => {
  input.value = xml ? SAMPLE_MIRTH_XML : SAMPLES[selected];
  sample.value = selected;
  if (xml) sample.value = draft === SAMPLES[selected] ? selected : "";
  render();
};
sample.onchange = () => { selected = sample.value; el("reload").click(); };
input.oninput = () => { if (!xml) sample.value = ""; render(); };
el("clear").onclick = () => { input.value = ""; input.oninput(); input.focus(); };
el("save").onclick = () => downloadBlob(exportName, output.textContent, "text/plain;charset=utf-8");
el("copy").onclick = async () => {
  const current = revision;
  try {
    await navigator.clipboard.writeText(output.textContent);
    if (revision === current) el("copy").textContent = "Copied";
  } catch {
    showStatus("Clipboard unavailable. Select the preview and copy manually.", true);
  }
};

async function loadFile(file) {
  if (!file) return;
  if (file.size > 262144) return showStatus("File exceeds 256 KiB. Current preview unchanged.", true);
  const current = ++revision;
  try {
    const data = await file.text();
    if (current !== revision) return;
    input.value = data;
    input.oninput();
  } catch { showStatus("Unable to read file.", true); }
}
el("import").onclick = () => {
  el("file").accept = xml ? ".xml" : ".txt,.hl7";
  el("file").click();
};
el("file").onchange = e => { loadFile(e.target.files[0]); e.target.value = ""; };
input.ondragover = e => e.preventDefault();
input.ondrop = e => { e.preventDefault(); loadFile(e.dataTransfer.files[0]); };
input.value = draft;
render();
