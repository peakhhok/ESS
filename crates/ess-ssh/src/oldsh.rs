//! Old shells (bash 4.2 of CentOS 7 / RHEL 7 / Amazon Linux 2) misread `case` inside `$( … )`: the `)` that ends a
//! pattern closes the substitution and the whole script stops with a syntax error. Writing `(pattern)` avoids it.

#[cfg(test)]
mod tests {
    /// Byte offsets (of the `$(`) where a `case` inside a command substitution has a pattern without its `(`.
    fn bare_patterns(text: &str) -> Vec<usize> {
        let mut bad = Vec::new();
        for (at, _) in text.match_indices("$(") {
            if text[at..].starts_with("$((") {
                continue;
            }
            // walk the substitution, counting parentheses outside quotes and comments
            let bytes = text.as_bytes();
            let (mut i, mut depth, mut quote, mut cases, mut expect_pattern) = (at + 2, 1i32, 0u8, 0u32, false);
            while i < bytes.len() && depth > 0 {
                let c = bytes[i];
                if quote != 0 {
                    if c == quote {
                        quote = 0;
                    } else if c == b'\\' && quote == b'"' {
                        i += 1;
                    }
                    i += 1;
                    continue;
                }
                let word_start = !(bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_' || bytes[i - 1] == b'-' || bytes[i - 1] == b'.');
                let word = |w: &str| word_start && bytes[i..].starts_with(w.as_bytes()) && bytes.get(i + w.len()).is_none_or(|n| !(n.is_ascii_alphanumeric() || *n == b'_'));
                if expect_pattern && !c.is_ascii_whitespace() {
                    expect_pattern = false;
                    if word("esac") {
                        cases = cases.saturating_sub(1);
                        i += 4;
                        continue;
                    }
                    if c != b'(' {
                        bad.push(at);
                        break;
                    }
                    // `(pattern)`: skip to its `)`
                    while i < bytes.len() && bytes[i] != b')' {
                        i += 1;
                    }
                    i += 1;
                    continue;
                }
                match c {
                    b'\'' | b'"' => quote = c,
                    b'\\' => i += 1,
                    b'#' if bytes[i - 1].is_ascii_whitespace() => {
                        while i < bytes.len() && bytes[i] != b'\n' {
                            i += 1;
                        }
                    }
                    b'(' => depth += 1,
                    b')' => depth -= 1,
                    b';' if cases > 0 && bytes.get(i + 1) == Some(&b';') => {
                        expect_pattern = true;
                        i += 1;
                    }
                    _ if word("case") => {
                        cases += 1;
                        // the pattern list starts after the `in`
                        if let Some(p) = [" in ", " in\n"].iter().filter_map(|w| text[i..].find(w)).min() {
                            i += p + 3;
                            expect_pattern = true;
                            continue;
                        }
                    }
                    _ if word("esac") => cases = cases.saturating_sub(1),
                    _ => {}
                }
                i += 1;
            }
        }
        bad
    }

    #[test]
    fn the_check_itself_sees_the_trap() {
        assert_eq!(bare_patterns(r#"x=$(while read -r a; do case "$a" in b) echo;; esac; done)"#).len(), 1);
        assert_eq!(bare_patterns("x=$(case $a in (b) echo;;\n  c) echo;; esac)").len(), 1);
        assert_eq!(bare_patterns("x=$(case $a in\n  b) echo;; esac); for v in 1; do :; done").len(), 1);
        assert!(bare_patterns(r#"x=$(case "$a" in (b|c*) echo;; (*) :;; esac); case $x in y) ;; esac"#).is_empty());
    }

    #[test]
    fn no_server_script_has_case_inside_a_substitution_without_the_opening_parenthesis() {
        let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut found = Vec::new();
        for entry in std::fs::read_dir(&src).unwrap() {
            let path = entry.unwrap().path();
            if path.file_name().is_some_and(|n| n == "oldsh.rs") || !path.extension().is_some_and(|e| e == "rs" || e == "sh") {
                continue;
            }
            let text = std::fs::read_to_string(&path).unwrap();
            for at in bare_patterns(&text) {
                found.push(format!("{}:{}", path.display(), text[..at].lines().count()));
            }
        }
        assert!(found.is_empty(), "write `(pattern)` here: {found:#?}");
    }
}
