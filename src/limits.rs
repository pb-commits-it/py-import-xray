use crate::trace::FormatArg;
use crate::{Error, Result};

pub const V1_MAX_BYTES: usize = 262_144;
pub const V1_MAX_NODES: usize = 2_048;
pub const V1_MAX_LINE_BYTES: usize = 512;
pub const V1_MAX_DEPTH: usize = 32;
pub const V1_MAX_NAME_BYTES: usize = 128;
pub const V1_MAX_OUTPUT_BYTES: usize = 2_097_152;

pub const V2_DEFAULT_MAX_BYTES: usize = 16_777_216;
pub const V2_DEFAULT_MAX_NODES: usize = 65_536;
pub const V2_DEFAULT_MAX_LINE_BYTES: usize = 4_096;
pub const V2_DEFAULT_MAX_DEPTH: usize = 256;
pub const V2_DEFAULT_MAX_NAME_BYTES: usize = 256;
pub const V2_DEFAULT_MAX_OUTPUT_BYTES: usize = 33_554_432;

pub const HARD_MAX_BYTES: usize = 134_217_728;
pub const HARD_MAX_NODES: usize = 500_000;
pub const HARD_MAX_LINE_BYTES: usize = 65_536;
pub const HARD_MAX_DEPTH: usize = 10_240;
pub const HARD_MAX_NAME_BYTES: usize = 256;
pub const HARD_MAX_OUTPUT_BYTES: usize = 134_217_728;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    pub max_bytes: usize,
    pub max_nodes: usize,
    pub max_line_bytes: usize,
    pub max_depth: usize,
    pub max_name_bytes: usize,
    pub max_output_bytes: usize,
}

impl Limits {
    pub const fn v1() -> Self {
        Self {
            max_bytes: V1_MAX_BYTES,
            max_nodes: V1_MAX_NODES,
            max_line_bytes: V1_MAX_LINE_BYTES,
            max_depth: V1_MAX_DEPTH,
            max_name_bytes: V1_MAX_NAME_BYTES,
            max_output_bytes: V1_MAX_OUTPUT_BYTES,
        }
    }

    pub const fn v2_default() -> Self {
        Self {
            max_bytes: V2_DEFAULT_MAX_BYTES,
            max_nodes: V2_DEFAULT_MAX_NODES,
            max_line_bytes: V2_DEFAULT_MAX_LINE_BYTES,
            max_depth: V2_DEFAULT_MAX_DEPTH,
            max_name_bytes: V2_DEFAULT_MAX_NAME_BYTES,
            max_output_bytes: V2_DEFAULT_MAX_OUTPUT_BYTES,
        }
    }

    pub const fn hard_ceilings() -> Self {
        Self {
            max_bytes: HARD_MAX_BYTES,
            max_nodes: HARD_MAX_NODES,
            max_line_bytes: HARD_MAX_LINE_BYTES,
            max_depth: HARD_MAX_DEPTH,
            max_name_bytes: HARD_MAX_NAME_BYTES,
            max_output_bytes: HARD_MAX_OUTPUT_BYTES,
        }
    }

    pub const fn for_format(format: FormatArg) -> Self {
        match format {
            FormatArg::Cpy314Post => Self::v1(),
            FormatArg::Cpy3ImportTime | FormatArg::Auto => Self::v2_default(),
        }
    }

    pub const fn max_allowed_for_format(format: FormatArg) -> Self {
        match format {
            FormatArg::Cpy314Post => Self::v1(),
            FormatArg::Cpy3ImportTime | FormatArg::Auto => Self::hard_ceilings(),
        }
    }

    pub fn validate_for_format(self, format: FormatArg) -> Result<Self> {
        let cap = Self::max_allowed_for_format(format);
        let ok = self.max_bytes >= 1
            && self.max_bytes <= cap.max_bytes
            && self.max_nodes >= 1
            && self.max_nodes <= cap.max_nodes
            && self.max_line_bytes >= 1
            && self.max_line_bytes <= cap.max_line_bytes
            && self.max_depth >= 1
            && self.max_depth <= cap.max_depth
            && self.max_name_bytes >= 1
            && self.max_name_bytes <= cap.max_name_bytes
            && self.max_output_bytes >= 1
            && self.max_output_bytes <= cap.max_output_bytes;
        if !ok {
            return Err(Error::global(2, "E_USAGE"));
        }
        Ok(self)
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub struct LimitOverrides {
    pub max_bytes: Option<usize>,
    pub max_nodes: Option<usize>,
    pub max_line_bytes: Option<usize>,
    pub max_depth: Option<usize>,
    pub max_output_bytes: Option<usize>,
}

impl LimitOverrides {
    pub fn resolve(self, format: FormatArg) -> Result<Limits> {
        let base = Limits::for_format(format);
        let resolved = Limits {
            max_bytes: self.max_bytes.unwrap_or(base.max_bytes),
            max_nodes: self.max_nodes.unwrap_or(base.max_nodes),
            max_line_bytes: self.max_line_bytes.unwrap_or(base.max_line_bytes),
            max_depth: self.max_depth.unwrap_or(base.max_depth),
            max_name_bytes: base.max_name_bytes,
            max_output_bytes: self.max_output_bytes.unwrap_or(base.max_output_bytes),
        };
        resolved.validate_for_format(format)
    }
}
