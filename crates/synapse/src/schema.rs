//! Deterministic Draft 2020-12 JSON Schema generators for Synapse.

use schemars::{JsonSchema, schema_for};

use crate::engram::priming::{PrimeAnswer, PrimeRequest};
use crate::engram::{EngramClientFrame, EngramServerFrame};
use crate::somad::{SomadClientFrame, SomadServerFrame};
use crate::tracker::TrackerProviderFrame;

/// Renders a canonical pretty-printed Draft 2020-12 JSON Schema string with trailing newline.
fn render_schema<T: JsonSchema>() -> String {
    let schema = schema_for!(T);
    let mut json =
        serde_json::to_string_pretty(&schema).expect("JSON Schema serialization must succeed");
    json.push('\n');
    json
}

/// Returns the Draft 2020-12 JSON Schema for [`SomadClientFrame`].
pub fn somad_client_frame_schema() -> String {
    render_schema::<SomadClientFrame>()
}

/// Returns the Draft 2020-12 JSON Schema for [`SomadServerFrame`].
pub fn somad_server_frame_schema() -> String {
    render_schema::<SomadServerFrame>()
}

/// Returns the Draft 2020-12 JSON Schema for [`EngramClientFrame`].
pub fn engram_client_frame_schema() -> String {
    render_schema::<EngramClientFrame>()
}

/// Returns the Draft 2020-12 JSON Schema for [`EngramServerFrame`].
pub fn engram_server_frame_schema() -> String {
    render_schema::<EngramServerFrame>()
}

/// Returns the Draft 2020-12 JSON Schema for [`PrimeRequest`].
pub fn priming_request_schema() -> String {
    render_schema::<PrimeRequest>()
}

/// Returns the Draft 2020-12 JSON Schema for [`PrimeAnswer`].
pub fn priming_answer_schema() -> String {
    render_schema::<PrimeAnswer>()
}

/// Returns the Draft 2020-12 JSON Schema for [`TrackerProviderFrame`].
pub fn tracker_provider_frame_schema() -> String {
    render_schema::<TrackerProviderFrame>()
}
