use std::fmt::Write as _;

use sha2::{Digest, Sha256};

use crate::models::ProfileScanResult;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BadgeTheme {
    Dark,
    Light,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BadgeStyle {
    Card,
    Flat,
}

#[must_use]
pub fn xml_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c if c.is_control() => {}
            c => out.push(c),
        }
    }
    out
}

#[must_use]
pub fn compute_etag(svg: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(svg.as_bytes());
    let digest = hex::encode(hasher.finalize());
    format!("\"{}\"", &digest[..16])
}

#[must_use]
pub fn render_profile_badge(
    result: &ProfileScanResult,
    theme: BadgeTheme,
    style: BadgeStyle,
) -> String {
    let mut sorted_techs: Vec<(&String, u64)> =
        result.technologies.iter().map(|(k, v)| (k, *v)).collect();
    sorted_techs.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(b.0)));

    match style {
        BadgeStyle::Flat => render_flat_badge(&result.profile.login, &sorted_techs, theme),
        BadgeStyle::Card => render_card_badge(
            &result.profile.login,
            result.repos.len(),
            &sorted_techs,
            theme,
        ),
    }
}

#[must_use]
pub fn render_unscanned_badge(username: &str, theme: BadgeTheme, style: BadgeStyle) -> String {
    let safe_user = xml_escape(username);
    match style {
        BadgeStyle::Flat => {
            let msg = format!("Scan @{safe_user}");
            let right_width = (msg.len() * 7 + 20).max(110);
            let total_width = 96 + right_width;
            let (bg_left, bg_right, text_right) = match theme {
                BadgeTheme::Dark => ("#070708", "#111827", "#38bdf8"),
                BadgeTheme::Light => ("#0f172a", "#f1f5f9", "#0369a1"),
            };
            format!(
                r##"<svg xmlns="http://www.w3.org/2000/svg" width="{total_width}" height="28" role="img" aria-label="STACKSCAN: {msg}">
<rect width="96" height="28" rx="4" fill="{bg_left}"/>
<rect x="92" width="{right_width_plus}" height="28" rx="4" fill="{bg_right}"/>
<text x="48" y="18" fill="#ffffff" font-family="Inter,Segoe UI,system-ui,sans-serif" font-size="11" font-weight="800" text-anchor="middle" letter-spacing="0.8">STACK//SCAN</text>
<text x="{right_cx}" y="18" fill="{text_right}" font-family="Inter,Segoe UI,system-ui,sans-serif" font-size="11" font-weight="600" text-anchor="middle">{msg}</text>
</svg>"##,
                right_width_plus = right_width + 4,
                right_cx = 96 + right_width / 2,
            )
        }
        BadgeStyle::Card => {
            let (bg, border, title_col, muted_col, accent) = palette(theme);
            format!(
                r##"<svg xmlns="http://www.w3.org/2000/svg" width="495" height="118" viewBox="0 0 495 118" role="img" aria-label="StackScan profile for @{safe_user}">
<rect x="0.5" y="0.5" width="494" height="117" rx="8" fill="{bg}" stroke="{border}"/>
<text x="20" y="34" fill="{title_col}" font-family="Inter,Segoe UI,system-ui,sans-serif" font-size="15" font-weight="800" letter-spacing="1">STACK<tspan fill="{accent}">//</tspan>SCAN</text>
<text x="475" y="34" fill="{muted_col}" font-family="JetBrains Mono,ui-monospace,monospace" font-size="12" text-anchor="end">@{safe_user}</text>
<text x="20" y="68" fill="{muted_col}" font-family="Inter,Segoe UI,system-ui,sans-serif" font-size="13">Profile not cached yet. Visit StackScan to run a live repository scan.</text>
<rect x="20" y="82" width="170" height="22" rx="11" fill="{accent}" fill-opacity="0.14" stroke="{accent}" stroke-opacity="0.45"/>
<text x="105" y="97" fill="{accent}" font-family="Inter,Segoe UI,system-ui,sans-serif" font-size="11" font-weight="700" text-anchor="middle">CLICK TO SCAN PROFILE</text>
</svg>"##
            )
        }
    }
}

fn render_flat_badge(username: &str, sorted_techs: &[(&String, u64)], theme: BadgeTheme) -> String {
    let summary = if sorted_techs.is_empty() {
        format!("@{username}")
    } else {
        sorted_techs
            .iter()
            .take(5)
            .map(|(t, _)| t.as_str())
            .collect::<Vec<_>>()
            .join(" · ")
    };
    let safe_summary = xml_escape(&summary);
    let safe_user = xml_escape(username);
    let right_width = (summary.chars().count() * 7 + 28).max(120);
    let left_width = 104;
    let total_width = left_width + right_width;

    let (bg_left, bg_right, text_right, border) = match theme {
        BadgeTheme::Dark => ("#070708", "#111318", "#e2e8f0", "#222226"),
        BadgeTheme::Light => ("#0f172a", "#f8fafc", "#0f172a", "#cbd5e1"),
    };

    format!(
        r##"<svg xmlns="http://www.w3.org/2000/svg" width="{total_width}" height="28" role="img" aria-label="StackScan @{safe_user}: {safe_summary}">
<rect x="0.5" y="0.5" width="{inner_w}" height="27" rx="4" fill="{bg_right}" stroke="{border}"/>
<rect x="0.5" y="0.5" width="{left_width}" height="27" rx="4" fill="{bg_left}"/>
<text x="52" y="18" fill="#ffffff" font-family="Inter,Segoe UI,system-ui,sans-serif" font-size="11" font-weight="800" text-anchor="middle" letter-spacing="0.8">STACK<tspan fill="#38bdf8">//</tspan>SCAN</text>
<text x="{right_cx}" y="18" fill="{text_right}" font-family="Inter,Segoe UI,system-ui,sans-serif" font-size="11" font-weight="600" text-anchor="middle">{safe_summary}</text>
</svg>"##,
        inner_w = total_width - 1,
        right_cx = left_width + right_width / 2,
    )
}

fn render_card_badge(
    username: &str,
    repo_count: usize,
    sorted_techs: &[(&String, u64)],
    theme: BadgeTheme,
) -> String {
    let (bg, border, title_col, muted_col, accent) = palette(theme);
    let safe_user = xml_escape(username);
    let total_techs = sorted_techs.len();

    let mut pills_svg = String::new();
    let mut x: usize = 20;
    let mut y: usize = 70;
    let max_x: usize = 475;
    let pill_height: usize = 24;

    for (tech, count) in sorted_techs.iter().take(10) {
        let label = format!("{} ({})", tech.to_ascii_uppercase(), count);
        let safe_label = xml_escape(&label);
        let pill_w = (label.chars().count() * 7 + 22).clamp(64, 210);

        if x + pill_w > max_x && x > 20 {
            x = 20;
            y += 32;
        }

        let pill_color = tech_accent_color(tech);
        let _ = writeln!(
            pills_svg,
            r##"<rect x="{x}" y="{y}" width="{pill_w}" height="{pill_height}" rx="12" fill="{pill_color}" fill-opacity="0.12" stroke="{pill_color}" stroke-opacity="0.5"/>
<text x="{tx}" y="{ty}" fill="{pill_color}" font-family="JetBrains Mono,ui-monospace,monospace" font-size="10.5" font-weight="600" text-anchor="middle">{safe_label}</text>"##,
            tx = x + pill_w / 2,
            ty = y + 16,
        );
        x += pill_w + 8;
    }

    if sorted_techs.is_empty() {
        let _ = writeln!(
            pills_svg,
            r##"<text x="20" y="88" fill="{muted_col}" font-family="Inter,Segoe UI,system-ui,sans-serif" font-size="12">No technologies detected across scanned public repositories.</text>"##
        );
    }

    let height = (y + pill_height + 24).max(124);

    format!(
        r##"<svg xmlns="http://www.w3.org/2000/svg" width="495" height="{height}" viewBox="0 0 495 {height}" role="img" aria-label="StackScan tech profile for @{safe_user}">
<rect x="0.5" y="0.5" width="494" height="{inner_h}" rx="8" fill="{bg}" stroke="{border}"/>
<circle cx="28" cy="29" r="8" fill="none" stroke="{accent}" stroke-width="1.5" stroke-dasharray="2.5 2"/>
<circle cx="28" cy="29" r="2.2" fill="{accent}"/>
<text x="44" y="34" fill="{title_col}" font-family="Inter,Segoe UI,system-ui,sans-serif" font-size="14" font-weight="900" letter-spacing="1.2">STACK<tspan fill="{accent}">//</tspan>SCAN</text>
<text x="475" y="33" fill="{title_col}" font-family="JetBrains Mono,ui-monospace,monospace" font-size="12" font-weight="600" text-anchor="end">@{safe_user}</text>
<text x="20" y="54" fill="{muted_col}" font-family="Inter,Segoe UI,system-ui,sans-serif" font-size="11.5">{repo_count} public repos scanned · {total_techs} technologies detected</text>
{pills_svg}</svg>"##,
        inner_h = height - 1,
    )
}

fn palette(
    theme: BadgeTheme,
) -> (
    &'static str,
    &'static str,
    &'static str,
    &'static str,
    &'static str,
) {
    match theme {
        BadgeTheme::Dark => ("#070708", "#222226", "#ffffff", "#9ca3af", "#38bdf8"),
        BadgeTheme::Light => ("#ffffff", "#e2e8f0", "#0f172a", "#475569", "#0284c7"),
    }
}

fn tech_accent_color(tech: &str) -> &'static str {
    match tech.to_ascii_lowercase().as_str() {
        "react" | "nextjs" | "astro" | "vue" | "nuxtjs" | "svelte" | "tailwindcss" | "vite" => {
            "#60a5fa"
        }
        "rust" | "axum" | "tokio" | "nodejs" | "express" | "fastify" | "fastapi" | "django"
        | "go" | "gin" | "python" => "#34d399",
        "docker" | "kubernetes" | "terraform" | "postgresql" | "sqlite" | "redis" | "mongodb"
        | "supabase" | "prisma" | "github-actions" | "aws" => "#fb923c",
        _ => "#a78bfa",
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;
    use crate::models::GitHubProfile;

    #[test]
    fn escapes_xml_special_characters_against_svg_xss() {
        let evil = r#"<script>alert("xss")</script>&'""#;
        let escaped = xml_escape(evil);
        assert!(!escaped.contains('<'));
        assert!(!escaped.contains('>'));
        assert!(escaped.contains("&lt;script&gt;"));
        assert!(escaped.contains("&amp;"));
        assert!(escaped.contains("&quot;"));
        assert!(escaped.contains("&#39;"));
    }

    #[test]
    fn renders_safe_svg_card_and_flat_badge() {
        let profile = ProfileScanResult {
            profile: GitHubProfile {
                login: "alice<xss>".to_string(),
                name: None,
                avatar_url: String::new(),
                bio: None,
                public_repos: 2,
                html_url: String::new(),
            },
            languages: BTreeMap::new(),
            technologies: BTreeMap::from([("rust".to_string(), 2), ("a&b<tag>".to_string(), 1)]),
            repos: vec![],
            scanned_at: 0,
            scope: "public".to_string(),
            demo: false,
            degraded: false,
            notice: None,
        };

        let card = render_profile_badge(&profile, BadgeTheme::Dark, BadgeStyle::Card);
        assert!(card.starts_with("<svg "));
        assert!(card.contains("@alice&lt;xss&gt;"));
        assert!(card.contains("A&amp;B&lt;TAG&gt; (1)"));
        assert!(!card.contains("<xss>"));

        let flat = render_profile_badge(&profile, BadgeTheme::Light, BadgeStyle::Flat);
        assert!(flat.starts_with("<svg "));
        assert!(!flat.contains("<tag>"));
    }
}
