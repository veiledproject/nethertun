//! Checks the skill the crate ships for coding agents: its form, as
//! <https://agentskills.io/specification> gives it, and its links into the
//! repository. An installer copies the skill out of the package, so it
//! links to files by their address on GitHub, which no other check follows.

use std::collections::HashSet;

const NAME: &str = "nethertun";
const BLOB: &str = "https://github.com/veiledproject/nethertun/blob/main/";

/// Returns the skill's text.
fn skill() -> String {
    let path = crate::root().join("skills").join(NAME).join("SKILL.md");
    std::fs::read_to_string(path).unwrap().replace("\r\n", "\n")
}

/// Returns the anchors GitHub gives the headings of `markdown`.
fn anchors(markdown: &str) -> HashSet<String> {
    let mut in_code = false;
    markdown
        .lines()
        .filter(|line| {
            if line.trim_start().starts_with("```") {
                in_code = !in_code;
            }
            !in_code && line.starts_with('#')
        })
        .map(|line| {
            line.trim_start_matches('#')
                .trim()
                .to_lowercase()
                .chars()
                .filter(|c| c.is_alphanumeric() || matches!(c, ' ' | '-' | '_'))
                .map(|c| if c == ' ' { '-' } else { c })
                .collect()
        })
        .collect()
}

#[test]
fn the_skill_has_the_form_agents_read() {
    let skill = skill();
    let (front, body) = skill
        .strip_prefix("---\n")
        .and_then(|rest| rest.split_once("\n---\n"))
        .expect("the front matter is between two lines of ---");
    let field = |name: &str| {
        front
            .lines()
            .find_map(|line| line.strip_prefix(name)?.strip_prefix(": "))
            .unwrap_or_else(|| panic!("the front matter has no {name}"))
    };
    assert_eq!(field("name"), NAME, "the name is the folder's");
    let description = field("description");
    assert!(description.len() <= 1024, "the description is too long");
    // Unquoted YAML ends a value at " #" and refuses ": " in it.
    assert!(!description.contains(": ") && !description.contains(" #"));
    assert!(body.lines().count() < 500, "the skill is too long");
}

#[test]
fn the_skills_links_lead_to_what_exists() {
    let skill = skill();
    let mut links = 0;
    for after in skill.split("](").skip(1) {
        let link = after.split(')').next().unwrap();
        assert!(link.starts_with("https://"), "{link}: not a whole address");
        let Some(target) = link.strip_prefix(BLOB) else {
            continue;
        };
        links += 1;
        let (file, anchor) = target
            .split_once('#')
            .map_or((target, None), |(file, anchor)| (file, Some(anchor)));
        let text = std::fs::read_to_string(crate::root().join(file))
            .unwrap_or_else(|error| panic!("{link}: {error}"));
        if let Some(anchor) = anchor {
            assert!(anchors(&text).contains(anchor), "{link}: no such heading");
        }
    }
    assert!(links > 0, "the skill links to nothing in the repository");
}
