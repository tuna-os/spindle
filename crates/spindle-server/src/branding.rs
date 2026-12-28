//! `[branding]`: an operator's own name, logo and stylesheet on the
//! built-in provider's pages. Absent, the pages are exactly the default.
//!
//! The files are read once, at startup, and inlined into each page: the
//! pages load nothing from anywhere, and a bad file stops the server
//! rather than serving a half-branded sign-in form.

use std::path::Path;

use ruma::serde::Base64;
use ruma::serde::base64::Standard;

use crate::config::BrandingConfig;

/// Every page carries these files inline, so they are kept small.
const MAX_LOGO_BYTES: usize = 256 * 1024;
const MAX_STYLESHEET_BYTES: usize = 512 * 1024;

/// A loaded `[branding]` section.
pub struct Branding {
    pub(crate) name: Option<String>,
    /// The logo as a `data:` URI.
    pub(crate) logo: Option<String>,
    pub(crate) stylesheet: String,
}

impl Branding {
    /// Read the files `config` names.
    ///
    /// # Errors
    ///
    /// When a file cannot be read, is too large, is not a supported image
    /// type, or is a stylesheet that would close its `<style>` element.
    pub fn load(config: &BrandingConfig) -> Result<Self, String> {
        let logo = match &config.logo_file {
            Some(path) => {
                let kind = image_type(path)?;
                let bytes = read("branding.logo_file", path, MAX_LOGO_BYTES)?;
                let encoded = Base64::<Standard, _>::new(bytes).encode();
                Some(format!("data:{kind};base64,{encoded}"))
            }
            None => None,
        };
        let stylesheet = match &config.stylesheet_file {
            Some(path) => {
                let bytes = read("branding.stylesheet_file", path, MAX_STYLESHEET_BYTES)?;
                let css = String::from_utf8(bytes).map_err(|_| {
                    format!("branding.stylesheet_file {}: not UTF-8", path.display())
                })?;
                if css.to_ascii_lowercase().contains("</style") {
                    return Err(format!(
                        "branding.stylesheet_file {}: must not contain </style",
                        path.display()
                    ));
                }
                css
            }
            None => String::new(),
        };
        Ok(Self {
            name: config.name.clone(),
            logo,
            stylesheet,
        })
    }
}

fn read(field: &str, path: &Path, limit: usize) -> Result<Vec<u8>, String> {
    let bytes =
        std::fs::read(path).map_err(|error| format!("{field} {}: {error}", path.display()))?;
    if bytes.len() > limit {
        return Err(format!(
            "{field} {}: larger than {limit} bytes",
            path.display()
        ));
    }
    Ok(bytes)
}

fn image_type(path: &Path) -> Result<&'static str, String> {
    let extension = path
        .extension()
        .and_then(|extension| extension.to_str())
        .map(str::to_ascii_lowercase);
    match extension.as_deref() {
        Some("png") => Ok("image/png"),
        Some("jpg" | "jpeg") => Ok("image/jpeg"),
        Some("webp") => Ok("image/webp"),
        Some("svg") => Ok("image/svg+xml"),
        _ => Err(format!(
            "branding.logo_file {}: use a .png, .jpg, .webp or .svg file",
            path.display()
        )),
    }
}
