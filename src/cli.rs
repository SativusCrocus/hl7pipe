use clap::{Parser, Subcommand};
use std::path::PathBuf;

#[derive(Debug, Parser)]
#[command(
    name = "hl7pipe",
    version,
    about = "Local HL7v2-to-FHIR R4 (US Core 6.1.0) & Da Vinci PAS 2.0.1 streaming daemon"
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Debug, Subcommand)]
pub enum Commands {
    /// Run the live MLLP -> Encrypted WAL -> US Core 6.1.0 / Da Vinci PAS streaming daemon
    Run {
        /// Path to the pipeline YAML configuration file
        #[arg(long, value_name = "PIPELINE_YAML")]
        config: PathBuf,
    },

    /// Validate fixture YAML configs, CSV crosswalks, and HL7v2 messages in a directory
    Check {
        /// Directory containing pipeline YAML, CSV crosswalk, and .hl7 fixture files
        #[arg(long, value_name = "DIR")]
        fixtures: PathBuf,
    },

    /// Convert a legacy Mirth Connect v4.5.2 XML channel export into executable hl7pipe.yaml
    ImportMirth {
        /// Path to the Mirth Connect channel XML export
        #[arg(value_name = "CHANNEL_XML")]
        channel_xml: PathBuf,

        /// Output path for the generated hl7pipe YAML configuration
        #[arg(long, value_name = "PIPELINE_YAML")]
        out: PathBuf,
    },

    /// Parse and inspect an HL7v2 message locally (delimiters, charset, segments, compiled fields)
    Inspect {
        /// Path to the HL7v2 message file
        #[arg(value_name = "MESSAGE_HL7")]
        message: PathBuf,

        /// Optional pipeline YAML dialect for LOINC crosswalk preview
        #[arg(long, value_name = "PIPELINE_YAML")]
        config: Option<PathBuf>,
    },

    /// Validate an HL7v2 message and its emitted FHIR Bundle against US Core 6.1.0
    Validate {
        /// US Core IG version to validate against (e.g. 6.1.0)
        #[arg(long = "us-core", default_value = "6.1.0")]
        us_core: String,

        /// Optional pipeline YAML dialect config
        #[arg(long, value_name = "PIPELINE_YAML")]
        config: Option<PathBuf>,

        /// Path to the HL7v2 message file
        #[arg(value_name = "MESSAGE_HL7")]
        message: PathBuf,
    },
}
