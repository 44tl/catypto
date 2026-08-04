use std::path::PathBuf;

pub struct Config {
    pub default_kdf: String,
}

impl Config {
    pub fn load() -> Self {
        let home = std::env::var_os("USERPROFILE")
            .or_else(|| std::env::var_os("HOME"))
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("."));
        let cfg_path = home.join(".catypto.toml");
        if !cfg_path.exists() {
            return Config::default();
        }
        let content = match std::fs::read_to_string(&cfg_path) {
            Ok(c) => c,
            Err(_) => return Config::default(),
        };
        let parsed: toml::Table = match toml::from_str(&content) {
            Ok(t) => t,
            Err(_) => return Config::default(),
        };
        let default_kdf = parsed
            .get("defaults")
            .and_then(|d| d.get("kdf"))
            .and_then(|k| k.as_str())
            .unwrap_or("recommended")
            .to_string();
        Config { default_kdf }
    }
}

impl Default for Config {
    fn default() -> Self {
        Config {
            default_kdf: "recommended".to_string(),
        }
    }
}
