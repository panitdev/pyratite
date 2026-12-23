use serde::{Deserialize, Serialize};
use std::fmt;

#[derive(Debug, thiserror::Error)]
pub enum UsernameError {
    #[error("username must be {min}-{max} characters")]
    Length { min: usize, max: usize },
    #[error("username may only contain characters allowed by the directory name policy")]
    InvalidChars,
    #[error("username must not start or end with a hyphen")]
    LeadingTrailingHyphen,
    #[error("username must not contain consecutive hyphens")]
    ConsecutiveHyphens,
    #[error("username must not start or end with a dot or contain consecutive dots")]
    InvalidDots,
}

/// The directory owns this policy; parsing a Username alone accepts the broad
/// dotted syntax, while identity creation enforces the directory's actual policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NamePolicy {
    Slug,
    Dotted,
}

impl NamePolicy {
    pub fn validate(self, raw: &str) -> Result<Username, UsernameError> {
        let folded = raw.to_ascii_lowercase();
        let (min, max) = match self {
            Self::Slug => (3, 32),
            Self::Dotted => (1, 64),
        };
        if folded.len() < min || folded.len() > max {
            return Err(UsernameError::Length { min, max });
        }
        if !folded.bytes().all(|c| {
            c.is_ascii_lowercase()
                || c.is_ascii_digit()
                || c == b'-'
                || (self == Self::Dotted && c == b'.')
        }) {
            return Err(UsernameError::InvalidChars);
        }
        if self == Self::Slug {
            if folded.starts_with('-') || folded.ends_with('-') {
                return Err(UsernameError::LeadingTrailingHyphen);
            }
            if folded.contains("--") {
                return Err(UsernameError::ConsecutiveHyphens);
            }
        }
        if folded.starts_with('.') || folded.ends_with('.') || folded.contains("..") {
            return Err(UsernameError::InvalidDots);
        }
        Ok(Username(folded))
    }
}

impl std::str::FromStr for NamePolicy {
    type Err = String;
    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "slug" => Ok(Self::Slug),
            "dotted" => Ok(Self::Dotted),
            _ => Err(format!("unknown name policy: {value}")),
        }
    }
}

#[derive(Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Username(String);

/// System and role names that nobody may sign up with, in any directory. The
/// migrations also reserve them in the default directory, for every caller.
pub(crate) const RESERVED_NAMES: [&str; 25] = [
    "abuse",
    "admin",
    "administrator",
    "autoconfig",
    "autodiscover",
    "ftp",
    "hostmaster",
    "info",
    "mailer-daemon",
    "marketing",
    "no-reply",
    "noc",
    "noreply",
    "postmaster",
    "pyratite",
    "root",
    "sales",
    "security",
    "spam",
    "support",
    "sysadmin",
    "usenet",
    "uucp",
    "webmaster",
    "www",
];

impl Username {
    pub fn new(raw: &str) -> Result<Self, UsernameError> {
        NamePolicy::Dotted.validate(raw)
    }

    pub fn with_policy(raw: &str, policy: NamePolicy) -> Result<Self, UsernameError> {
        policy.validate(raw)
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Whether this is a system or role name, such as `postmaster`. Public
    /// sign-up refuses these; operators and services may still assign them.
    pub fn is_reserved(&self) -> bool {
        RESERVED_NAMES.contains(&self.0.as_str())
    }
}

impl TryFrom<String> for Username {
    type Error = UsernameError;
    fn try_from(s: String) -> Result<Self, Self::Error> {
        Self::new(&s)
    }
}

impl From<Username> for String {
    fn from(u: Username) -> String {
        u.0
    }
}

impl fmt::Display for Username {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl fmt::Debug for Username {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Username({})", self.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn slug_preserves_existing_syntax() {
        for name in [
            "alice",
            "bob-smith",
            "user123",
            "a1b",
            "admin",
            &"a".repeat(32),
        ] {
            assert!(NamePolicy::Slug.validate(name).is_ok(), "{name}");
        }
        for name in [
            "",
            "ab",
            &"a".repeat(33),
            "-alice",
            "alice-",
            "al--ice",
            "al.ice",
            "al_ice",
            "al ice",
            "élise",
        ] {
            assert!(NamePolicy::Slug.validate(name).is_err(), "{name}");
        }
    }
    #[test]
    fn dotted_syntax_and_boundaries() {
        for name in ["a", "ab", "jane.doe", "-", "a--b", &"a".repeat(64)] {
            assert!(NamePolicy::Dotted.validate(name).is_ok(), "{name}");
        }
        for name in [
            "",
            &"a".repeat(65),
            ".alice",
            "alice.",
            "a..b",
            "a_b",
            "a+b",
            "a@b",
            "a b",
            "Kate",
        ] {
            assert!(NamePolicy::Dotted.validate(name).is_err(), "{name}");
        }
        assert_ne!(
            Username::new("jane.doe").unwrap(),
            Username::new("janedoe").unwrap()
        );
        assert_eq!(Username::new("Alice.Doe").unwrap().as_str(), "alice.doe");
    }
    #[test]
    fn serialization_does_not_apply_a_directory_policy() {
        for name in ["admin", "a", "jane.doe"] {
            let parsed = Username::new(name).unwrap();
            assert_eq!(
                serde_json::from_str::<Username>(&serde_json::to_string(&parsed).unwrap()).unwrap(),
                parsed
            );
        }
    }
}
