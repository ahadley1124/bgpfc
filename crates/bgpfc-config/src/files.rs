//! The files a configuration is read from: the one named, and those it has
//! with `include` (`docs/config.md`, "Files").
//!
//! Every position in the configuration is a line of all the files put one
//! after the other, so that a [`Pos`] stays two numbers wherever it goes;
//! [`Files::locate`] tells the file and the line in it.

use std::fmt;
use std::path::{Path, PathBuf};

use crate::error::{ConfigError, Pos};
use crate::lexer;
use crate::parser::{self, Statement};

/// How deep files may include files.
const DEPTH: usize = 8;

/// One file.
#[derive(Clone, Debug, PartialEq, Eq)]
struct File {
    name: String,
    text: String,
    /// The lines before it, of the files read earlier.
    before: u32,
    /// Where another has it from.
    included: Option<Pos>,
}

/// All of them, in the order they were read.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Files(Vec<File>);

/// A place in one of the files.
pub(crate) struct Place<'a> {
    pub(crate) file: &'a str,
    pub(crate) pos: Pos,
    /// The line there.
    pub(crate) line: Option<&'a str>,
}

impl fmt::Display for Place<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.file, self.pos)
    }
}

impl Files {
    /// The place that `pos` is.
    pub(crate) fn locate(&self, pos: Pos) -> Place<'_> {
        let at = self.0.partition_point(|f| f.before < pos.line);
        let Some(file) = self.0.get(at.saturating_sub(1)) else {
            return Place {
                file: "",
                pos,
                line: None,
            };
        };
        let line = pos.line - file.before;
        Place {
            file: &file.name,
            pos: Pos { line, ..pos },
            line: file.text.lines().nth(line.saturating_sub(1) as usize),
        }
    }

    /// The files `read`, in the order they were read, each with its text.
    pub(crate) fn of(read: Vec<(String, String)>) -> Files {
        let mut before = 0;
        let file = |(name, text): (String, String)| {
            let lines = u32::try_from(text.lines().count()).unwrap_or(u32::MAX);
            let file = File {
                name,
                text,
                before,
                included: None,
            };
            before = before.saturating_add(lines.max(1));
            file
        };
        Files(read.into_iter().map(file).collect())
    }

    /// The position in all of them of `pos` in the file `name`.
    pub(crate) fn pos(&self, name: &str, pos: Pos) -> Pos {
        let file = self.0.iter().find(|f| f.name == name);
        Pos {
            line: pos.line + file.map_or(0, |f| f.before),
            ..pos
        }
    }

    /// `warning` as one of the first file, which is the one its reader
    /// knows: that of an included file says where it is.
    pub(crate) fn of_the_first(&self, warning: ConfigError) -> ConfigError {
        let mut pos = warning.pos;
        let mut from = None;
        loop {
            let at = self.0.partition_point(|f| f.before < pos.line);
            match (at.checked_sub(1).and_then(|i| self.0.get(i))).and_then(|f| f.included) {
                Some(included) => {
                    from.get_or_insert_with(|| self.locate(warning.pos).to_string());
                    pos = included;
                }
                None => break,
            }
        }
        match from {
            Some(from) => ConfigError::new(pos, format!("{from}: {}", warning.message)),
            None => warning,
        }
    }

    /// Read `text`, the file `name`, and what it includes. `path` is where it
    /// is; without one it may include nothing.
    pub(crate) fn read(
        name: &str,
        text: &str,
        path: Option<&Path>,
    ) -> (Files, Vec<Statement>, Vec<ConfigError>) {
        let mut reading = Reading::default();
        let mut on_the_way = path.map(canonical).into_iter().collect();
        let statements = reading.file(name, text.to_owned(), path, None, &mut on_the_way);
        (reading.files, statements, reading.errors)
    }
}

/// A path to compare with others.
fn canonical(path: &Path) -> PathBuf {
    std::fs::canonicalize(path).unwrap_or_else(|_| path.to_owned())
}

#[derive(Default)]
struct Reading {
    files: Files,
    errors: Vec<ConfigError>,
    /// The lines of all files so far.
    lines: u32,
}

impl Reading {
    /// The statements of a file, each `include` replaced by those of the file
    /// it names. `on_the_way` are the files that led here, this one last.
    fn file(
        &mut self,
        name: &str,
        text: String,
        path: Option<&Path>,
        included: Option<Pos>,
        on_the_way: &mut Vec<PathBuf>,
    ) -> Vec<Statement> {
        let before = self.lines;
        let lines = u32::try_from(text.lines().count()).unwrap_or(u32::MAX);
        // One more: an error may be at the end, after the last line.
        self.lines = self.lines.saturating_add(lines).saturating_add(1);
        let (tokens, mut errors) = lexer::lex(&text);
        let (statements, more) = parser::parse(&tokens);
        errors.extend(more);
        self.files.0.push(File {
            name: name.to_owned(),
            text,
            before,
            included,
        });
        self.errors.extend(errors.into_iter().map(|mut e| {
            e.pos.line = e.pos.line.saturating_add(before);
            e
        }));
        let mut out = Vec::with_capacity(statements.len());
        for mut s in statements {
            s.shift(before);
            if s.keyword == "include" {
                out.extend(self.include(&s, path, on_the_way));
            } else {
                out.push(s);
            }
        }
        out
    }

    /// The statements of the file that `s` names.
    fn include(
        &mut self,
        s: &Statement,
        path: Option<&Path>,
        on_the_way: &mut Vec<PathBuf>,
    ) -> Vec<Statement> {
        match open(s, path, on_the_way) {
            Ok((path, text)) => {
                on_the_way.push(canonical(&path));
                let name = path.display().to_string();
                let out = self.file(&name, text, Some(&path), Some(s.pos), on_the_way);
                on_the_way.pop();
                out
            }
            Err(message) => {
                self.errors.push(ConfigError::new(s.pos, message));
                Vec::new()
            }
        }
    }
}

/// Read the file that the `include` statement `s` of the one at `path` names.
fn open(
    s: &Statement,
    path: Option<&Path>,
    on_the_way: &[PathBuf],
) -> Result<(PathBuf, String), String> {
    let (true, [name]) = (s.block.is_none(), &s.args[..]) else {
        return Err("`include` takes the name of a file".to_owned());
    };
    let Some(path) = path else {
        return Err("`include` works in a file only".to_owned());
    };
    // An absolute name replaces the directory.
    let file = path.parent().unwrap_or(Path::new("")).join(&name.value);
    if on_the_way.contains(&canonical(&file)) {
        return Err(format!("{} includes itself", file.display()));
    }
    if on_the_way.len() > DEPTH {
        return Err(format!("files are included more than {DEPTH} deep"));
    }
    match std::fs::read_to_string(&file) {
        Ok(text) => Ok((file, text)),
        Err(e) => Err(format!("cannot read {}: {e}", file.display())),
    }
}

#[cfg(test)]
mod tests {
    use crate::{LoadError, parse_file};
    use std::path::PathBuf;

    struct Dir(PathBuf);

    impl Dir {
        fn new(name: &str, files: &[(&str, &str)]) -> Dir {
            let dir = std::env::temp_dir().join(format!("bgpfc-{name}-{}", std::process::id()));
            std::fs::create_dir_all(dir.join("sub")).unwrap();
            for (name, text) in files {
                std::fs::write(dir.join(name), text).unwrap();
            }
            Dir(dir)
        }

        /// What reading `main` says, without the directory's name.
        fn errors(&self) -> String {
            match parse_file(&self.0.join("main")) {
                Ok(_) => String::new(),
                Err(LoadError::Io(..)) => "io".to_owned(),
                Err(LoadError::Config(e)) => {
                    let dir = format!("{}/", self.0.display());
                    e.to_string().replace(&dir, "")
                }
            }
        }
    }

    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    const MAIN: &str = "router-id 192.0.2.1; local-as 65000;\ninclude sub/lists;\n\
        policy P { term a { match prefix-list L; action accept; } }\n";

    /// A file's own directory is where its names start.
    #[test]
    fn statements_of_included_files_count_where_they_are() {
        let dir = Dir::new(
            "include",
            &[
                ("main", MAIN),
                ("sub/lists", "# lists\ninclude \"../more\";\n"),
                ("more", "prefix-list L { 10.0.0.0/8; }"),
            ],
        );
        let cfg = parse_file(&dir.0.join("main")).unwrap();
        assert_eq!(cfg.prefix_lists[0].name, "L");
        assert_eq!(cfg.policies.len(), 1);
    }

    #[test]
    fn errors_and_warnings_name_the_file() {
        let bad = "prefix-list L { 10.0.0.0/8; }\nneighbor 192.0.2.9 { remote-as 0; }\n";
        let dir = Dir::new("include-errors", &[("main", MAIN), ("sub/lists", bad)]);
        let said = dir.errors();
        assert!(said.contains("\nsub/lists:2:32: "), "{said}");
        assert!(
            said.contains("\n  neighbor 192.0.2.9 { remote-as 0; }\n"),
            "{said}"
        );
        // Its syntax, and what comes after it.
        std::fs::write(dir.0.join("sub/lists"), "prefix-list L {\n").unwrap();
        std::fs::write(dir.0.join("main"), format!("{MAIN}bad;\n}}\n")).unwrap();
        let said = dir.errors();
        assert!(said.contains("main:5:1: unexpected `}`"), "{said}");
        assert!(said.contains("sub/lists:1:"), "{said}");
        let warned = "prefix-list L { 10.0.0.0/8; }\nneighbor 192.0.2.9 { remote-as 65535; \
                      import P; export P; }\n";
        std::fs::write(dir.0.join("sub/lists"), warned).unwrap();
        std::fs::write(dir.0.join("main"), MAIN).unwrap();
        let cfg = parse_file(&dir.0.join("main")).unwrap();
        let reserved = &cfg.warnings[0];
        assert_eq!((reserved.pos.line, reserved.pos.col), (2, 1));
        assert!(
            reserved.message.contains("sub/lists:2:32: AS 65535"),
            "{reserved:?}"
        );
    }

    #[test]
    fn a_file_that_cannot_be_included_says_why() {
        for (main, says) in [
            ("include;", "main:1:1: `include` takes the name of a file"),
            ("include nothing;", "main:1:1: cannot read nothing: "),
            ("include main;", "main:1:1: main includes itself"),
            (
                "include sub/lists;",
                "sub/lists:1:1: sub/../main includes itself",
            ),
        ] {
            let dir = Dir::new(
                "include-bad",
                &[("main", main), ("sub/lists", "include ../main;")],
            );
            let said = dir.errors();
            assert!(said.contains(says), "{main}: {said}");
        }
        let e = crate::parse_str("t", "include x;").unwrap_err();
        assert!(e.to_string().contains("works in a file only"));
    }
}
