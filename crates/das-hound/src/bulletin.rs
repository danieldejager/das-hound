use chrono::{DateTime, Utc};
use das_hound_store::BulletinRecord;
use quick_xml::events::Event;
use quick_xml::Reader;

use crate::error::{AppError, Result};

#[derive(Debug, Clone)]
pub struct RssItem {
    pub title: String,
    pub link: Option<String>,
    pub guid: Option<String>,
    pub pub_date: Option<String>,
    pub content: String,
}

pub fn parse_rss(xml: &str) -> Result<Vec<RssItem>> {
    let mut reader = Reader::from_str(xml);
    reader.config_mut().trim_text(false);

    let mut items = Vec::new();
    let mut in_item = false;
    let mut current_tag: Option<String> = None;
    let mut title = String::new();
    let mut link = String::new();
    let mut guid = String::new();
    let mut pub_date = String::new();
    let mut content = String::new();
    let mut buf = Vec::new();

    loop {
        match reader.read_event_into(&mut buf) {
            Ok(Event::Start(event)) => {
                let name = local_name(event.name().as_ref());
                if name == "item" {
                    in_item = true;
                    title.clear();
                    link.clear();
                    guid.clear();
                    pub_date.clear();
                    content.clear();
                    current_tag = None;
                } else if in_item {
                    current_tag = Some(name);
                }
            }
            Ok(Event::Empty(event)) => {
                let name = local_name(event.name().as_ref());
                if in_item && name == "guid" {
                    current_tag = None;
                }
            }
            Ok(Event::Text(text)) => {
                if in_item {
                    if let Some(tag) = current_tag.as_deref() {
                        let value = text
                            .unescape()
                            .map_err(|err| AppError::Parse(format!("rss text: {err}")))?;
                        append_field(
                            tag,
                            &value,
                            &mut title,
                            &mut link,
                            &mut guid,
                            &mut pub_date,
                            &mut content,
                        );
                    }
                }
            }
            Ok(Event::CData(text)) => {
                if in_item {
                    if let Some(tag) = current_tag.as_deref() {
                        let value = String::from_utf8_lossy(text.as_ref());
                        append_field(
                            tag,
                            &value,
                            &mut title,
                            &mut link,
                            &mut guid,
                            &mut pub_date,
                            &mut content,
                        );
                    }
                }
            }
            Ok(Event::End(event)) => {
                let name = local_name(event.name().as_ref());
                if name == "item" && in_item {
                    items.push(RssItem {
                        title: title.trim().to_string(),
                        link: nonempty(&link),
                        guid: nonempty(&guid),
                        pub_date: nonempty(&pub_date),
                        content: unwrap_pre(&content),
                    });
                    in_item = false;
                    current_tag = None;
                } else if in_item {
                    current_tag = None;
                }
            }
            Ok(Event::Eof) => break,
            Err(err) => {
                return Err(AppError::Parse(format!("rss xml: {err}")));
            }
            _ => {}
        }
        buf.clear();
    }

    Ok(items)
}

fn append_field(
    tag: &str,
    value: &str,
    title: &mut String,
    link: &mut String,
    guid: &mut String,
    pub_date: &mut String,
    content: &mut String,
) {
    match tag {
        "title" => title.push_str(value),
        "link" => link.push_str(value),
        "guid" => guid.push_str(value),
        "pubDate" | "pubdate" => pub_date.push_str(value),
        "encoded" | "content" => content.push_str(value),
        _ => {}
    }
}

fn local_name(name: &[u8]) -> String {
    let raw = String::from_utf8_lossy(name);
    raw.rsplit([':', '}']).next().unwrap_or(&raw).to_string()
}

fn nonempty(value: &str) -> Option<String> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

fn unwrap_pre(content: &str) -> String {
    let trimmed = content.trim();
    let without_open = trimmed
        .strip_prefix("<pre>")
        .or_else(|| trimmed.strip_prefix("<PRE>"))
        .unwrap_or(trimmed);
    without_open
        .strip_suffix("</pre>")
        .or_else(|| without_open.strip_suffix("</PRE>"))
        .unwrap_or(without_open)
        .trim()
        .to_string()
}

pub fn item_to_bulletin(item: &RssItem) -> Result<BulletinRecord> {
    let guid = item
        .guid
        .clone()
        .or_else(|| item.link.clone())
        .ok_or_else(|| AppError::Parse("rss item is missing guid and link".into()))?;
    let bulletin_id = extract_bulletin_id(&guid)
        .or_else(|| item.link.as_deref().and_then(extract_bulletin_id))
        .or_else(|| extract_bulletin_id(&item.content))
        .ok_or_else(|| AppError::Parse(format!("could not find a bulletin id in {guid}")))?;

    let summary = parse_summary(&item.content);
    Ok(BulletinRecord {
        guid,
        bulletin_id,
        title: item.title.clone(),
        link: item.link.clone(),
        published_at: item.pub_date.as_deref().and_then(parse_pub_date),
        product: summary.product,
        publisher: summary.publisher,
        operating_system: summary.operating_system,
        resolution: summary.resolution,
        cve_names: summary.cve_names,
        cvss_max: summary
            .cvss_max
            .or_else(|| parse_cvss_from_title(&item.title)),
        raw_text: item.content.clone(),
    })
}

pub fn extract_bulletin_id(value: &str) -> Option<String> {
    let bytes = value.as_bytes();
    let mut i = 0;
    while i + 8 < bytes.len() {
        if value[i..].starts_with("ESB-") || value[i..].starts_with("ASB-") {
            let rest = &value[i..];
            let end = rest
                .char_indices()
                .find(|(_, ch)| !(ch.is_ascii_alphanumeric() || *ch == '-' || *ch == '.'))
                .map(|(idx, _)| idx)
                .unwrap_or(rest.len());
            let candidate = rest[..end].trim_end_matches('/');
            if candidate.len() >= 12 {
                return Some(candidate.to_string());
            }
        }
        i += 1;
    }
    None
}

#[derive(Default)]
struct SummaryFields {
    product: Option<String>,
    publisher: Option<String>,
    operating_system: Option<String>,
    resolution: Option<String>,
    cve_names: Vec<String>,
    cvss_max: Option<f64>,
}

fn parse_summary(text: &str) -> SummaryFields {
    let mut fields = SummaryFields::default();
    let mut collecting_cves = false;
    let mut cve_blob = String::new();

    for line in text.lines() {
        let trimmed = line.trim();
        if collecting_cves {
            if is_summary_boundary(trimmed) {
                fields.cve_names = extract_cves(&cve_blob);
                collecting_cves = false;
            } else {
                cve_blob.push(' ');
                cve_blob.push_str(trimmed);
                continue;
            }
        }

        if let Some(value) = field_value(trimmed, "Product:") {
            fields.product = Some(value);
        } else if let Some(value) = field_value(trimmed, "Publisher:") {
            fields.publisher = Some(value);
        } else if let Some(value) = field_value(trimmed, "Operating System:") {
            fields.operating_system = Some(value);
        } else if let Some(value) = field_value(trimmed, "Resolution:") {
            fields.resolution = Some(value);
        } else if let Some(value) = field_value(trimmed, "CVE Names:") {
            collecting_cves = true;
            cve_blob = value;
        } else if fields.cvss_max.is_none() {
            if let Some(score) = parse_cvss_max(trimmed) {
                fields.cvss_max = Some(score);
            }
        }
    }

    if collecting_cves {
        fields.cve_names = extract_cves(&cve_blob);
    }
    fields
}

fn field_value(line: &str, label: &str) -> Option<String> {
    line.strip_prefix(label)
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
}

fn is_summary_boundary(line: &str) -> bool {
    line.is_empty()
        || line.starts_with("Original Bulletin:")
        || line.starts_with("Comment:")
        || line.starts_with("Product:")
        || line.starts_with("Publisher:")
        || line.starts_with("Operating System:")
        || line.starts_with("Resolution:")
        || line.starts_with('-')
}

fn extract_cves(text: &str) -> Vec<String> {
    let mut found = Vec::new();
    for token in text.split(|ch: char| ch.is_whitespace() || ch == ',' || ch == ';') {
        let token = token.trim();
        if token.starts_with("CVE-") && !found.iter().any(|existing| existing == token) {
            found.push(token.to_string());
        }
    }
    found
}

fn parse_cvss_max(line: &str) -> Option<f64> {
    let marker = "CVSS (Max):";
    let idx = line.find(marker)?;
    let rest = line[idx + marker.len()..].trim();
    if rest.to_ascii_lowercase().starts_with("none") {
        return None;
    }
    let number: String = rest
        .chars()
        .take_while(|ch| ch.is_ascii_digit() || *ch == '.')
        .collect();
    number.parse().ok()
}

fn parse_cvss_from_title(title: &str) -> Option<f64> {
    parse_cvss_max(title)
}

fn parse_pub_date(value: &str) -> Option<String> {
    DateTime::parse_from_rfc2822(value).ok().map(|dt| {
        dt.with_timezone(&Utc)
            .to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = include_str!("../tests/fixtures/auscert-rss-sample.xml");

    #[test]
    fn parses_sample_feed_and_summary_fields() {
        let items = parse_rss(SAMPLE).unwrap();
        assert_eq!(items.len(), 3);

        let first = item_to_bulletin(&items[0]).unwrap();
        assert_eq!(first.bulletin_id, "ESB-2026.17161");
        assert_eq!(first.product.as_deref(), Some("suse/kiosk/tigervnc-x11vnc"));
        assert_eq!(first.publisher.as_deref(), Some("SUSE"));
        assert_eq!(first.operating_system.as_deref(), Some("SUSE"));
        assert_eq!(first.resolution.as_deref(), Some("Patch/Upgrade"));
        assert!(first.cve_names.contains(&"CVE-2026-86138".to_string()));
        assert!(first.cve_names.contains(&"CVE-2026-15059".to_string()));
        assert_eq!(first.cvss_max, Some(7.4));
        assert!(first
            .raw_text
            .contains("AUSCERT External Security Bulletin"));

        let third = item_to_bulletin(&items[2]).unwrap();
        assert_eq!(third.bulletin_id, "ESB-2026.17159");
        assert!(third.cve_names.is_empty());
        assert_eq!(third.cvss_max, None);
    }
}
