//! Only proven Git configuration queries may skip the write checks.

use super::{Arguments, Options, Word};

#[derive(PartialEq, Eq)]
pub(super) enum Access {
    Read,
    PossibleWrite,
}

pub(super) fn access(opts: &Options, args: &[Word], arguments: Arguments) -> Access {
    if arguments == Arguments::Template
        || opts.has(&["--add", "--unset", "--unset-all", "--replace-all"])
        || opts.unknown()
    {
        return Access::PossibleWrite;
    }
    if matches!(
        args.first().and_then(Word::fixed_literal),
        Some("get" | "list")
    ) {
        return Access::Read;
    }
    // Legacy config stops parsing options at the key. A following flag
    // can be the new value, even if it looks exactly like a read action.
    let first = opts.operands.first().copied();
    // Once an explicit action is fixed, its query operands may be dynamic.
    // An implicit query instead needs an exact argument count through the end.
    let fixed = args
        .iter()
        .take_while(|w| w.fixed_literal().is_some())
        .count();
    let reads = [
        "-l",
        "--list",
        "--get",
        "--get-all",
        "--get-regexp",
        "--get-urlmatch",
        "--get-color",
        "--get-colorbool",
    ];
    let prefix = first.map_or(fixed, |key| key.min(fixed));
    if opts
        .flags
        .iter()
        .any(|f| f.index < prefix && reads.contains(&f.name.as_str()))
    {
        return Access::Read;
    }
    // A lone dotted key is an implicit lookup. Do not mistake a bare
    // subcommand such as 'edit' for a key.
    match opts.operands.as_slice() {
        [key]
            if fixed == args.len()
                && key + 1 == args.len()
                && args
                    .get(*key)
                    .and_then(Word::literal)
                    .is_some_and(|k| k.contains('.')) =>
        {
            Access::Read
        }
        _ => Access::PossibleWrite,
    }
}

#[test]
fn only_proven_queries_skip_config_write_guards() {
    for (args, read) in [
        (&["core.hooksPath"][..], true),
        (&["--local", "--", "core.excludesFile"], true),
        (&["get", "--all", "core.hooksPath"], true),
        (&["--file", "cfg", "--get", "core.hooksPath"], true),
        (&["--file", "cfg", "--unset", "core.hooksPath"], false),
        (&["core.hooksPath", "--get"], false),
        (&["--unset", "core.hooksPath"], false),
        (&["--unknown", "core.hooksPath"], false),
        (&["edit"], false),
        (&["set", "core.hooksPath", "get"], false),
    ] {
        let words: Vec<_> = args.iter().copied().map(Word::literal_argument).collect();
        let opts = Options::parse("config", &words);
        assert_eq!(
            access(&opts, &words, Arguments::Complete) == Access::Read,
            read,
            "{args:?}"
        );
    }
}
