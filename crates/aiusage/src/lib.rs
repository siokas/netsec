//! The AI usage sample: which AI services the devices on a client network used.

pub mod catalogue;
pub mod report;
pub mod sampler;
pub mod store;

pub use catalogue::{Catalogue, Kind, Service, catalogue};
pub use report::render_ai_usage_report;
pub use sampler::{Limits, Row, Sampler, SamplerConfig, Totals, strip_vlan};
pub use store::{AiUsageStore, MAX_SAMPLES, SampleRecord, SampleState, StoreError};
