use crate::error::CmdError;
use qrcode::render::svg;
use qrcode::{EcLevel, QrCode};

/// Render the identity fingerprint as a local SVG QR code. Nothing leaves the device.
pub fn fingerprint_svg(fingerprint: &str) -> Result<String, CmdError> {
    let code = QrCode::with_error_correction_level(fingerprint.as_bytes(), EcLevel::M)
        .map_err(|e| CmdError::internal(format!("Could not build the QR code: {e}")))?;
    Ok(code
        .render::<svg::Color>()
        .min_dimensions(208, 208)
        .dark_color(svg::Color("#000000"))
        .light_color(svg::Color("#ffffff"))
        .quiet_zone(true)
        .build())
}

#[cfg(test)]
mod tests {
    #[test]
    fn qr_is_self_contained_svg() {
        let svg = super::fingerprint_svg("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef").unwrap();
        assert!(svg.contains("<svg xmlns=\"http://www.w3.org/2000/svg\""));
        assert!(svg.ends_with("</svg>"));
        assert!(!svg.contains("<script"));
        assert!(!svg.contains("href"));
        // The only URL in the document is the SVG namespace.
        assert_eq!(svg.matches("http").count(), 1);
    }
}
