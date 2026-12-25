use std::collections::{BTreeMap, BTreeSet};

use serde_json::Value;

use crate::models::{GitHubProfile, ProfileScanResult, ScannedRepo};

pub const TARGET_MANIFEST_LIMIT: usize = 8;

/// Selects high-signal manifest files from a repository's file tree for content inspection.
#[must_use]
pub fn select_manifest_paths(tree_paths: &[String]) -> Vec<String> {
    let mut prioritized: Vec<(u8, &String)> = Vec::new();

    for path in tree_paths {
        let lower = path.to_ascii_lowercase();
        let depth = path.matches('/').count();
        if depth > 2 {
            continue;
        }

        let priority = match lower.as_str() {
            "package.json" => Some(0),
            "cargo.toml" => Some(0),
            "pyproject.toml" => Some(0),
            "go.mod" => Some(0),
            "requirements.txt" => Some(1),
            "gemfile" | "composer.json" | "pom.xml" | "pubspec.yaml" | "mix.exs" => Some(1),
            "build.gradle" | "build.gradle.kts" => Some(1),
            _ if lower.ends_with("/package.json") && depth == 1 => Some(2),
            _ if lower.ends_with("/cargo.toml") && depth == 1 => Some(2),
            _ if lower.ends_with("/pyproject.toml") && depth == 1 => Some(2),
            _ if lower.ends_with("/requirements.txt") && depth == 1 => Some(3),
            _ if lower.ends_with("/go.mod") && depth == 1 => Some(3),
            _ if lower.ends_with(".csproj") && depth <= 1 => Some(2),
            _ => None,
        };

        if let Some(p) = priority {
            prioritized.push((p, path));
        }
    }

    prioritized.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(b.1)));
    prioritized
        .into_iter()
        .take(TARGET_MANIFEST_LIMIT)
        .map(|(_, p)| p.clone())
        .collect()
}

/// Detects normalized technology slugs from repository tree paths, manifest contents, and GitHub language bytes.
#[must_use]
pub fn detect_technologies(
    tree_paths: &[String],
    manifests: &BTreeMap<String, String>,
    languages: &BTreeMap<String, u64>,
) -> Vec<String> {
    let mut techs = BTreeSet::new();

    detect_from_languages(languages, &mut techs);
    detect_from_tree_paths(tree_paths, &mut techs);

    for (path, content) in manifests {
        let file_name = path.rsplit('/').next().unwrap_or(path).to_ascii_lowercase();

        match file_name.as_str() {
            "package.json" => detect_from_package_json(content, &mut techs),
            "cargo.toml" => detect_from_cargo_toml(content, &mut techs),
            "pyproject.toml" => detect_from_pyproject(content, &mut techs),
            "requirements.txt" => detect_from_requirements(content, &mut techs),
            "go.mod" => detect_from_go_mod(content, &mut techs),
            "gemfile" => detect_from_gemfile(content, &mut techs),
            "composer.json" => detect_from_composer_json(content, &mut techs),
            "pom.xml" | "build.gradle" | "build.gradle.kts" => detect_from_jvm(content, &mut techs),
            "pubspec.yaml" => detect_from_pubspec(content, &mut techs),
            "mix.exs" => detect_from_mix_exs(content, &mut techs),
            _ if file_name.ends_with(".csproj") => detect_from_csproj(content, &mut techs),
            _ => {}
        }
    }

    techs.into_iter().collect()
}

/// Detects normalized technology slugs purely from GitHub repository metadata
/// (primary language and topics) without making additional tree or manifest API calls.
#[must_use]
pub fn detect_technologies_from_metadata(language: Option<&str>, topics: &[String]) -> Vec<String> {
    let mut techs = BTreeSet::new();
    if let Some(lang) = language {
        let mut lang_map = BTreeMap::new();
        lang_map.insert(lang.to_string(), 1);
        detect_from_languages(&lang_map, &mut techs);
    }
    detect_from_topics(topics, &mut techs);
    techs.into_iter().collect()
}

/// Merges normalized technology slugs recognized from GitHub repository topics.
pub fn detect_from_topics(topics: &[String], techs: &mut BTreeSet<String>) {
    for raw in topics {
        let normalized = raw.trim().to_ascii_lowercase();
        let mapped = match normalized.as_str() {
            "react" | "reactjs" | "react-js" => Some("react"),
            "nextjs" | "next-js" | "next" => Some("nextjs"),
            "astro" | "astrojs" => Some("astro"),
            "vue" | "vuejs" | "vue-js" => Some("vue"),
            "nuxt" | "nuxtjs" | "nuxt-js" => Some("nuxtjs"),
            "svelte" | "sveltekit" => Some("svelte"),
            "solidjs" | "solid-js" => Some("solidjs"),
            "angular" | "angularjs" => Some("angular"),
            "tailwindcss" | "tailwind-css" | "tailwind" => Some("tailwindcss"),
            "vite" | "vitejs" => Some("vite"),
            "webpack" => Some("webpack"),
            "nodejs" | "node-js" | "node" => Some("nodejs"),
            "express" | "expressjs" => Some("express"),
            "fastify" => Some("fastify"),
            "nestjs" => Some("nestjs"),
            "hono" => Some("hono"),
            "trpc" => Some("trpc"),
            "graphql" => Some("graphql"),
            "grpc" => Some("grpc"),
            "axum" => Some("axum"),
            "actix" | "actix-web" => Some("actix"),
            "tokio" => Some("tokio"),
            "rocket" => Some("rocket"),
            "rust" | "rustlang" | "rust-lang" => Some("rust"),
            "typescript" | "ts" => Some("typescript"),
            "javascript" | "js" => Some("javascript"),
            "python" | "python3" => Some("python"),
            "fastapi" => Some("fastapi"),
            "django" => Some("django"),
            "flask" => Some("flask"),
            "pytorch" | "torch" => Some("pytorch"),
            "tensorflow" => Some("tensorflow"),
            "scikit-learn" | "sklearn" => Some("scikit-learn"),
            "langchain" => Some("langchain"),
            "openai" => Some("openai"),
            "anthropic" | "claude" => Some("anthropic"),
            "go" | "golang" => Some("go"),
            "gin" => Some("gin"),
            "fiber" => Some("fiber"),
            "java" => Some("java"),
            "spring" | "spring-boot" => Some("spring"),
            "kotlin" => Some("kotlin"),
            "csharp" | "c-sharp" => Some("csharp"),
            "dotnet" | "aspnet" => Some("dotnet"),
            "cpp" | "c++" => Some("c++"),
            "swift" => Some("swift"),
            "dart" => Some("dart"),
            "flutter" => Some("flutter"),
            "ruby" => Some("ruby"),
            "rails" | "ruby-on-rails" => Some("rails"),
            "php" => Some("php"),
            "laravel" => Some("laravel"),
            "elixir" => Some("elixir"),
            "phoenix" => Some("phoenix"),
            "postgres" | "postgresql" => Some("postgresql"),
            "mysql" => Some("mysql"),
            "sqlite" | "sqlite3" => Some("sqlite"),
            "mongodb" | "mongo" => Some("mongodb"),
            "redis" => Some("redis"),
            "prisma" => Some("prisma"),
            "drizzle" | "drizzle-orm" => Some("drizzle"),
            "supabase" => Some("supabase"),
            "firebase" => Some("firebase"),
            "convex" => Some("convex"),
            "docker" | "dockerfile" => Some("docker"),
            "kubernetes" | "k8s" => Some("kubernetes"),
            "terraform" => Some("terraform"),
            "github-actions" => Some("github-actions"),
            "gitlab-ci" => Some("gitlab-ci"),
            "aws" | "amazon-web-services" => Some("aws"),
            "gcp" | "google-cloud" => Some("gcp"),
            "cloudflare" | "cloudflare-workers" => Some("cloudflare"),
            "vercel" => Some("vercel"),
            "netlify" => Some("netlify"),
            "flyio" | "fly-io" => Some("flyio"),
            "render" => Some("render"),
            "playwright" => Some("playwright"),
            "vitest" => Some("vitest"),
            "jest" => Some("jest"),
            "cypress" => Some("cypress"),
            "threejs" | "three-js" => Some("threejs"),
            "gsap" => Some("gsap"),
            "react-native" => Some("react-native"),
            "expo" => Some("expo"),
            "electron" => Some("electron"),
            "tauri" => Some("tauri"),
            "webassembly" | "wasm" => Some("webassembly"),
            "nix" | "nixos" => Some("nix"),
            "zig" => Some("zig"),
            "solidity" => Some("solidity"),
            "stripe" => Some("stripe"),
            "clerk" => Some("clerk"),
            "remotion" => Some("remotion"),
            _ => None,
        };
        if let Some(slug) = mapped {
            techs.insert(slug.to_string());
        }
    }
}

fn detect_from_languages(languages: &BTreeMap<String, u64>, techs: &mut BTreeSet<String>) {
    for lang in languages.keys() {
        let mapped = match lang.to_ascii_lowercase().as_str() {
            "typescript" => Some("typescript"),
            "javascript" => Some("javascript"),
            "rust" => Some("rust"),
            "python" => Some("python"),
            "go" => Some("go"),
            "java" => Some("java"),
            "kotlin" => Some("kotlin"),
            "c#" => Some("csharp"),
            "c++" => Some("c++"),
            "c" => Some("c"),
            "ruby" => Some("ruby"),
            "php" => Some("php"),
            "swift" => Some("swift"),
            "dart" => Some("dart"),
            "elixir" => Some("elixir"),
            "shell" | "bash" => Some("shell"),
            "html" => Some("html"),
            "css" | "scss" | "sass" => Some("css"),
            "astro" => Some("astro"),
            "svelte" => Some("svelte"),
            "vue" => Some("vue"),
            "dockerfile" => Some("docker"),
            "hcl" => Some("terraform"),
            "nix" => Some("nix"),
            "zig" => Some("zig"),
            "solidity" => Some("solidity"),
            _ => None,
        };
        if let Some(slug) = mapped {
            techs.insert(slug.to_string());
        }
    }
}

fn detect_from_tree_paths(tree_paths: &[String], techs: &mut BTreeSet<String>) {
    for path in tree_paths {
        let lower = path.to_ascii_lowercase();
        let file = lower.rsplit('/').next().unwrap_or(&lower);

        if file == "dockerfile" || file.starts_with("dockerfile.") {
            techs.insert("docker".to_string());
        }
        if matches!(
            file,
            "docker-compose.yml" | "docker-compose.yaml" | "compose.yml" | "compose.yaml"
        ) {
            techs.insert("docker".to_string());
        }
        if lower.starts_with(".github/workflows/")
            && (lower.ends_with(".yml") || lower.ends_with(".yaml"))
        {
            techs.insert("github-actions".to_string());
        }
        if file == ".gitlab-ci.yml" {
            techs.insert("gitlab-ci".to_string());
        }
        if lower.ends_with(".tf") || lower.ends_with(".tfvars") {
            techs.insert("terraform".to_string());
        }
        if file == "chart.yaml" || lower.contains("k8s/") || lower.contains("kubernetes/") {
            techs.insert("kubernetes".to_string());
        }
        if file.starts_with("astro.config.") {
            techs.insert("astro".to_string());
        }
        if file.starts_with("next.config.") {
            techs.insert("nextjs".to_string());
        }
        if file.starts_with("nuxt.config.") {
            techs.insert("nuxtjs".to_string());
        }
        if file.starts_with("vite.config.") {
            techs.insert("vite".to_string());
        }
        if file.starts_with("svelte.config.") {
            techs.insert("svelte".to_string());
        }
        if file.starts_with("tailwind.config.") {
            techs.insert("tailwindcss".to_string());
        }
        if file == "schema.prisma" {
            techs.insert("prisma".to_string());
        }
        if file.starts_with("drizzle.config.") {
            techs.insert("drizzle".to_string());
        }
        if lower.starts_with("supabase/") || file == "supabase.toml" {
            techs.insert("supabase".to_string());
        }
        if lower.starts_with("convex/") {
            techs.insert("convex".to_string());
        }
        if file == "vercel.json" {
            techs.insert("vercel".to_string());
        }
        if file == "netlify.toml" {
            techs.insert("netlify".to_string());
        }
        if file == "fly.toml" {
            techs.insert("flyio".to_string());
        }
        if file == "render.yaml" {
            techs.insert("render".to_string());
        }
        if file == "wrangler.toml" || file == "wrangler.json" || file == "wrangler.jsonc" {
            techs.insert("cloudflare".to_string());
        }
        if file.starts_with("playwright.config.") {
            techs.insert("playwright".to_string());
        }
        if file.starts_with("vitest.config.") {
            techs.insert("vitest".to_string());
        }
        if file.starts_with("jest.config.") {
            techs.insert("jest".to_string());
        }
        if file.starts_with("cypress.config.") {
            techs.insert("cypress".to_string());
        }
        if file == "tsconfig.json" {
            techs.insert("typescript".to_string());
        }
        if file == "biome.json" || file == "biome.jsonc" {
            techs.insert("biome".to_string());
        }
        if file.starts_with("eslint.config.") || file.starts_with(".eslintrc") {
            techs.insert("eslint".to_string());
        }
        if file.starts_with(".prettierrc") || file.starts_with("prettier.config.") {
            techs.insert("prettier".to_string());
        }
        if file == "pnpm-lock.yaml" {
            techs.insert("pnpm".to_string());
        }
        if file == "bun.lock" || file == "bun.lockb" {
            techs.insert("bun".to_string());
        }
        if file == "yarn.lock" {
            techs.insert("yarn".to_string());
        }
        if file == "flake.nix" {
            techs.insert("nix".to_string());
        }
        if lower.ends_with(".proto") {
            techs.insert("grpc".to_string());
        }
        if lower.ends_with(".graphql") || lower.ends_with(".gql") {
            techs.insert("graphql".to_string());
        }
    }
}

fn detect_from_package_json(content: &str, techs: &mut BTreeSet<String>) {
    let Ok(json) = serde_json::from_str::<Value>(content) else {
        return;
    };
    techs.insert("nodejs".to_string());

    let mut dep_names: Vec<String> = Vec::new();
    for section in ["dependencies", "devDependencies", "peerDependencies"] {
        if let Some(obj) = json.get(section).and_then(Value::as_object) {
            dep_names.extend(obj.keys().map(|k| k.to_ascii_lowercase()));
        }
    }

    for dep in &dep_names {
        let matched = match dep.as_str() {
            "react" | "react-dom" => Some("react"),
            "next" => Some("nextjs"),
            "astro" => Some("astro"),
            "vue" => Some("vue"),
            "nuxt" => Some("nuxtjs"),
            "svelte" | "@sveltejs/kit" => Some("svelte"),
            "solid-js" => Some("solidjs"),
            "@angular/core" => Some("angular"),
            "tailwindcss" | "@tailwindcss/vite" => Some("tailwindcss"),
            "vite" => Some("vite"),
            "webpack" => Some("webpack"),
            "express" => Some("express"),
            "fastify" => Some("fastify"),
            "@nestjs/core" => Some("nestjs"),
            "hono" => Some("hono"),
            "@trpc/server" | "@trpc/client" => Some("trpc"),
            "graphql" | "@apollo/client" | "apollo-server" => Some("graphql"),
            "prisma" | "@prisma/client" => Some("prisma"),
            "drizzle-orm" => Some("drizzle"),
            "mongoose" | "mongodb" => Some("mongodb"),
            "pg" | "postgres" => Some("postgresql"),
            "mysql2" | "mysql" => Some("mysql"),
            "better-sqlite3" | "@libsql/client" | "sqlite3" => Some("sqlite"),
            "redis" | "ioredis" | "@upstash/redis" => Some("redis"),
            "@supabase/supabase-js" => Some("supabase"),
            "firebase" | "firebase-admin" => Some("firebase"),
            "convex" => Some("convex"),
            "@clerk/nextjs" | "@clerk/clerk-react" | "@clerk/expo" => Some("clerk"),
            "stripe" => Some("stripe"),
            "openai" | "@ai-sdk/openai" => Some("openai"),
            "@anthropic-ai/sdk" | "@ai-sdk/anthropic" => Some("anthropic"),
            "ai" | "@google/genai" | "@google/generative-ai" => Some("ai-sdk"),
            "langchain" | "@langchain/core" => Some("langchain"),
            "playwright" | "@playwright/test" => Some("playwright"),
            "vitest" => Some("vitest"),
            "jest" => Some("jest"),
            "cypress" => Some("cypress"),
            "three" => Some("threejs"),
            "gsap" => Some("gsap"),
            "react-native" => Some("react-native"),
            "expo" => Some("expo"),
            "electron" => Some("electron"),
            "@tauri-apps/api" | "@tauri-apps/cli" => Some("tauri"),
            "socket.io" | "socket.io-client" => Some("socketio"),
            "zod" => Some("zod"),
            "@tanstack/react-query" => Some("tanstack-query"),
            "redux" | "@reduxjs/toolkit" => Some("redux"),
            "zustand" => Some("zustand"),
            "typescript" => Some("typescript"),
            "eslint" => Some("eslint"),
            "prettier" => Some("prettier"),
            "@biomejs/biome" => Some("biome"),
            "oxlint" => Some("oxlint"),
            "sass" => Some("sass"),
            "bootstrap" => Some("bootstrap"),
            "storybook" | "@storybook/react" => Some("storybook"),
            "remotion" => Some("remotion"),
            _ if dep.starts_with("@aws-sdk/") => Some("aws"),
            _ if dep.starts_with("@google-cloud/") => Some("gcp"),
            _ if dep.starts_with("@cloudflare/") => Some("cloudflare"),
            _ => None,
        };
        if let Some(slug) = matched {
            techs.insert(slug.to_string());
        }
    }
}

fn detect_from_cargo_toml(content: &str, techs: &mut BTreeSet<String>) {
    techs.insert("rust".to_string());
    let Ok(doc) = content.parse::<toml::Value>() else {
        return;
    };

    let mut crates: Vec<String> = Vec::new();
    for section in ["dependencies", "dev-dependencies", "build-dependencies"] {
        if let Some(tbl) = doc.get(section).and_then(toml::Value::as_table) {
            crates.extend(tbl.keys().map(|k| k.to_ascii_lowercase()));
        }
    }
    if let Some(ws_deps) = doc
        .get("workspace")
        .and_then(|w| w.get("dependencies"))
        .and_then(toml::Value::as_table)
    {
        crates.extend(ws_deps.keys().map(|k| k.to_ascii_lowercase()));
    }

    for krate in &crates {
        let matched = match krate.as_str() {
            "axum" => Some("axum"),
            "actix-web" => Some("actix"),
            "rocket" => Some("rocket"),
            "tokio" => Some("tokio"),
            "serde" => Some("serde"),
            "sqlx" => Some("sqlx"),
            "diesel" => Some("diesel"),
            "rusqlite" | "libsql" => Some("sqlite"),
            "postgres" | "tokio-postgres" => Some("postgresql"),
            "redis" => Some("redis"),
            "tauri" => Some("tauri"),
            "wasm-bindgen" => Some("webassembly"),
            "leptos" => Some("leptos"),
            "yew" => Some("yew"),
            "bevy" => Some("bevy"),
            "polars" => Some("polars"),
            "tonic" | "prost" => Some("grpc"),
            "clap" => Some("clap"),
            "ratatui" => Some("ratatui"),
            "ort" | "candle-core" => Some("ai-ml"),
            _ => None,
        };
        if let Some(slug) = matched {
            techs.insert(slug.to_string());
        }
    }
}

fn detect_from_pyproject(content: &str, techs: &mut BTreeSet<String>) {
    techs.insert("python".to_string());
    let lower = content.to_ascii_lowercase();
    detect_python_tokens(&lower, techs);
    if lower.contains("[tool.poetry]") {
        techs.insert("poetry".to_string());
    }
    if lower.contains("[tool.uv]") {
        techs.insert("uv".to_string());
    }
}

fn detect_from_requirements(content: &str, techs: &mut BTreeSet<String>) {
    techs.insert("python".to_string());
    let lower = content.to_ascii_lowercase();
    detect_python_tokens(&lower, techs);
}

fn detect_python_tokens(lower: &str, techs: &mut BTreeSet<String>) {
    const RULES: &[(&str, &str)] = &[
        ("fastapi", "fastapi"),
        ("django", "django"),
        ("flask", "flask"),
        ("torch", "pytorch"),
        ("tensorflow", "tensorflow"),
        ("scikit-learn", "scikit-learn"),
        ("sklearn", "scikit-learn"),
        ("pandas", "pandas"),
        ("numpy", "numpy"),
        ("polars", "polars"),
        ("pydantic", "pydantic"),
        ("sqlalchemy", "sqlalchemy"),
        ("psycopg", "postgresql"),
        ("pymongo", "mongodb"),
        ("redis", "redis"),
        ("celery", "celery"),
        ("pytest", "pytest"),
        ("langchain", "langchain"),
        ("openai", "openai"),
        ("anthropic", "anthropic"),
        ("transformers", "huggingface"),
        ("streamlit", "streamlit"),
        ("gradio", "gradio"),
        ("playwright", "playwright"),
        ("opencv-python", "opencv"),
    ];
    for (needle, slug) in RULES {
        if contains_package_token(lower, needle) {
            techs.insert((*slug).to_string());
        }
    }
}

fn detect_from_go_mod(content: &str, techs: &mut BTreeSet<String>) {
    techs.insert("go".to_string());
    let lower = content.to_ascii_lowercase();
    const RULES: &[(&str, &str)] = &[
        ("github.com/gin-gonic/gin", "gin"),
        ("github.com/gofiber/fiber", "fiber"),
        ("github.com/labstack/echo", "echo"),
        ("github.com/go-chi/chi", "chi"),
        ("gorm.io/gorm", "gorm"),
        ("google.golang.org/grpc", "grpc"),
        ("github.com/redis/go-redis", "redis"),
        ("github.com/jackc/pgx", "postgresql"),
        ("github.com/spf13/cobra", "cobra"),
        ("github.com/prometheus/client_golang", "prometheus"),
    ];
    for (needle, slug) in RULES {
        if lower.contains(needle) {
            techs.insert((*slug).to_string());
        }
    }
}

fn detect_from_gemfile(content: &str, techs: &mut BTreeSet<String>) {
    techs.insert("ruby".to_string());
    let lower = content.to_ascii_lowercase();
    if lower.contains("rails") {
        techs.insert("rails".to_string());
    }
    if lower.contains("sidekiq") {
        techs.insert("redis".to_string());
    }
    if lower.contains("pg") {
        techs.insert("postgresql".to_string());
    }
}

fn detect_from_composer_json(content: &str, techs: &mut BTreeSet<String>) {
    techs.insert("php".to_string());
    let lower = content.to_ascii_lowercase();
    if lower.contains("laravel/framework") {
        techs.insert("laravel".to_string());
    }
    if lower.contains("symfony/") {
        techs.insert("symfony".to_string());
    }
}

fn detect_from_jvm(content: &str, techs: &mut BTreeSet<String>) {
    let lower = content.to_ascii_lowercase();
    if lower.contains("kotlin") {
        techs.insert("kotlin".to_string());
    } else {
        techs.insert("java".to_string());
    }
    if lower.contains("springframework") || lower.contains("spring-boot") {
        techs.insert("spring".to_string());
    }
    if lower.contains("postgresql") {
        techs.insert("postgresql".to_string());
    }
}

fn detect_from_pubspec(content: &str, techs: &mut BTreeSet<String>) {
    techs.insert("dart".to_string());
    if content.to_ascii_lowercase().contains("flutter") {
        techs.insert("flutter".to_string());
    }
}

fn detect_from_mix_exs(content: &str, techs: &mut BTreeSet<String>) {
    techs.insert("elixir".to_string());
    if content.to_ascii_lowercase().contains(":phoenix") {
        techs.insert("phoenix".to_string());
    }
}

fn detect_from_csproj(content: &str, techs: &mut BTreeSet<String>) {
    techs.insert("csharp".to_string());
    techs.insert("dotnet".to_string());
    if content.to_ascii_lowercase().contains("npgsql") {
        techs.insert("postgresql".to_string());
    }
}

fn contains_package_token(haystack: &str, needle: &str) -> bool {
    for (idx, _) in haystack.match_indices(needle) {
        let before_ok = idx == 0
            || !haystack.as_bytes()[idx - 1].is_ascii_alphanumeric()
                && haystack.as_bytes()[idx - 1] != b'-'
                && haystack.as_bytes()[idx - 1] != b'_';
        let after_idx = idx + needle.len();
        let after_ok = after_idx >= haystack.len()
            || !haystack.as_bytes()[after_idx].is_ascii_alphanumeric()
                && haystack.as_bytes()[after_idx] != b'-'
                && haystack.as_bytes()[after_idx] != b'_';
        if before_ok && after_ok {
            return true;
        }
    }
    false
}

/// Built-in deterministic showcase profile for `/demo`, `/api/profile/demo`, and `/api/badge/demo.svg`.
#[must_use]
pub fn demo_profile_result(now_ms: i64) -> ProfileScanResult {
    let repos = vec![
        ScannedRepo {
            name: "stackscan".to_string(),
            html_url: "https://github.com/SrivarsanK/stackscan".to_string(),
            language: Some("Rust".to_string()),
            private: false,
            stargazers_count: 128,
            updated_at: "2026-12-24T18:00:00Z".to_string(),
            languages: BTreeMap::from([
                ("Rust".to_string(), 94_200),
                ("Astro".to_string(), 24_500),
                ("TypeScript".to_string(), 18_400),
                ("CSS".to_string(), 9_800),
            ]),
            technologies: vec![
                "astro".to_string(),
                "axum".to_string(),
                "docker".to_string(),
                "github-actions".to_string(),
                "rust".to_string(),
                "sqlite".to_string(),
                "tokio".to_string(),
                "typescript".to_string(),
            ],
            error: None,
        },
        ScannedRepo {
            name: "realtime-telemetry-web".to_string(),
            html_url: "https://github.com/demo/realtime-telemetry-web".to_string(),
            language: Some("TypeScript".to_string()),
            private: false,
            stargazers_count: 84,
            updated_at: "2026-12-20T14:30:00Z".to_string(),
            languages: BTreeMap::from([
                ("TypeScript".to_string(), 78_600),
                ("CSS".to_string(), 14_100),
            ]),
            technologies: vec![
                "docker".to_string(),
                "github-actions".to_string(),
                "nextjs".to_string(),
                "playwright".to_string(),
                "postgresql".to_string(),
                "react".to_string(),
                "tailwindcss".to_string(),
                "typescript".to_string(),
            ],
            error: None,
        },
        ScannedRepo {
            name: "edge-inference-worker".to_string(),
            html_url: "https://github.com/demo/edge-inference-worker".to_string(),
            language: Some("Python".to_string()),
            private: false,
            stargazers_count: 61,
            updated_at: "2026-12-15T09:15:00Z".to_string(),
            languages: BTreeMap::from([
                ("Python".to_string(), 52_300),
                ("Rust".to_string(), 22_000),
            ]),
            technologies: vec![
                "docker".to_string(),
                "fastapi".to_string(),
                "github-actions".to_string(),
                "pydantic".to_string(),
                "pytest".to_string(),
                "python".to_string(),
                "redis".to_string(),
                "rust".to_string(),
            ],
            error: None,
        },
    ];

    let mut languages: BTreeMap<String, u64> = BTreeMap::new();
    let mut technologies: BTreeMap<String, u64> = BTreeMap::new();
    for repo in &repos {
        for (lang, bytes) in &repo.languages {
            *languages.entry(lang.clone()).or_insert(0) += *bytes;
        }
        for tech in &repo.technologies {
            *technologies.entry(tech.clone()).or_insert(0) += 1;
        }
    }

    ProfileScanResult {
        profile: GitHubProfile {
            login: "demo".to_string(),
            name: Some("StackScan Demo Engineer".to_string()),
            avatar_url: "https://avatars.githubusercontent.com/u/583231?v=4".to_string(),
            bio: Some(
                "Offline demo profile showcasing Rust, TypeScript, Astro, Python, SQLite, and Docker stack detection."
                    .to_string(),
            ),
            public_repos: repos.len() as u64,
            html_url: "https://github.com/SrivarsanK/stackscan".to_string(),
        },
        languages,
        technologies,
        repos,
        scanned_at: now_ms,
        scope: "public".to_string(),
        demo: true,
        degraded: false,
        notice: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_multi_ecosystem_manifests_and_tree_signals() {
        let tree = vec![
            "package.json".to_string(),
            "Cargo.toml".to_string(),
            "Dockerfile".to_string(),
            ".github/workflows/ci.yml".to_string(),
            "astro.config.mjs".to_string(),
            "prisma/schema.prisma".to_string(),
        ];

        let mut manifests = BTreeMap::new();
        manifests.insert(
            "package.json".to_string(),
            r#"{"dependencies":{"react":"^19.0.0","tailwindcss":"^4.0.0"},"devDependencies":{"vitest":"^3.0.0","typescript":"^5.7.0"}}"#.to_string(),
        );
        manifests.insert(
            "Cargo.toml".to_string(),
            "[dependencies]\naxum = \"0.8\"\ntokio = \"1\"\nrusqlite = \"0.35\"\n".to_string(),
        );

        let langs = BTreeMap::from([
            ("Rust".to_string(), 50_000),
            ("TypeScript".to_string(), 20_000),
        ]);

        let detected = detect_technologies(&tree, &manifests, &langs);
        for expected in [
            "astro",
            "axum",
            "docker",
            "github-actions",
            "nodejs",
            "prisma",
            "react",
            "rust",
            "sqlite",
            "tailwindcss",
            "tokio",
            "typescript",
            "vitest",
        ] {
            assert!(
                detected.iter().any(|t| t == expected),
                "expected {expected} in {detected:?}"
            );
        }
    }

    #[test]
    fn detects_python_and_go_ecosystems_without_false_substrings() {
        let mut manifests = BTreeMap::new();
        manifests.insert(
            "pyproject.toml".to_string(),
            "[project]\ndependencies = [\"fastapi>=0.115\", \"pydantic>=2.9\", \"pytest\"]\n"
                .to_string(),
        );
        manifests.insert(
            "go.mod".to_string(),
            "module example.com/app\nrequire github.com/gin-gonic/gin v1.10.0\n".to_string(),
        );

        let detected = detect_technologies(&[], &manifests, &BTreeMap::new());
        for expected in ["python", "fastapi", "pydantic", "pytest", "go", "gin"] {
            assert!(detected.iter().any(|t| t == expected));
        }
    }

    #[test]
    fn detects_technologies_from_repo_language_and_topics_metadata() {
        let topics = vec![
            "Next-JS".to_string(),
            "tailwindcss".to_string(),
            "docker".to_string(),
            "postgresql".to_string(),
            "unknown-topic-xyz".to_string(),
        ];
        let detected = detect_technologies_from_metadata(Some("TypeScript"), &topics);
        for expected in [
            "typescript",
            "nextjs",
            "tailwindcss",
            "docker",
            "postgresql",
        ] {
            assert!(
                detected.iter().any(|t| t == expected),
                "expected {expected} in {detected:?}"
            );
        }
        assert!(!detected.iter().any(|t| t == "unknown-topic-xyz"));
    }
}
