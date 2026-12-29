//! Classifier boundaries independent of shell parsing.
use super::{AstGuard, Options, Word, command_lookup, destructive, effects::Effect};

#[test]
fn only_literal_command_lookup_options_stop_wrapper_unwrapping() {
    for (args, lookup) in [
        (&["-v", "eval"][..], true),
        (&["-p", "-V", "mkfs"], true),
        (&["-pv", "--", "git"], true),
        (&["--", "-v", "git"], false),
        (&["-p", "git", "-v"], false),
        (&["-xv", "git"], false),
    ] {
        let words: Vec<_> = args.iter().copied().map(Word::literal_argument).collect();
        assert_eq!(command_lookup(&words), lookup, "{args:?}");
    }
}

#[test]
fn optional_and_required_attached_values_own_the_whole_suffix() {
    for (arg, name, value) in [
        ("-qunormal", "-u", "normal"),
        ("-Ssigning-key", "-S", "signing-key"),
        ("-tnotes", "-t", "notes"),
    ] {
        let args = [arg, "-n"].map(Word::literal_argument);
        let opts = Options::parse("commit", &args);
        assert_eq!(opts.flags.iter().filter(|f| f.name == "-n").count(), 1);
        assert_eq!(opts.flags.last().map(|f| f.index), Some(1));
        let option = opts.flags.iter().find(|f| f.name == name);
        assert_eq!(option.and_then(|f| f.value(&args)), Some(value));
    }
}

#[test]
fn null_device_keeps_the_configured_write_check() {
    let word = Word::literal_argument("of=/dev/null");
    let effects = destructive::dd(&word, super::Arguments::Complete);
    assert!(matches!(effects.as_slice(), [Effect::Write(_)]));
    let guard = AstGuard::new(crate::AstGuardConfig {
        protected_files: vec!["null".into()],
        ..crate::AstGuardConfig::default()
    });
    assert!(guard.check("dd of=/dev/null").is_blocked());
}
