//! Pure AST inspection extracting resolved `git` usage and `git commit` intents
//! (`-C` composition, variable-resolved `-m`, commit index scope, and git-only command purity)
//! so `broxy run` can enforce pre-exec leak checks and scope `check-only` hook tokens safely.

mod flow;
mod syntax;

use super::analyzer::{Options, command_basename, executable};
use super::eval::{TaintEnv, Word, evaluate, node_text};
use std::collections::{HashMap, HashSet};
use std::ops::Range;
use std::path::PathBuf;
use syntax::parse_script;
use tree_sitter::Node;

/// Effective Git index/working-tree scope of a detected `git commit` invocation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CommitIndexScope {
    /// Standard `git commit` over staged index only.
    StagedOnly,
    /// `git commit -a` / `--all` (commits staged + modified tracked files).
    AllTracked,
    /// `git commit <path...>` (commits specified path operands directly).
    Paths(Vec<String>),
    /// A preceding Git subcommand may have changed the index in the same script.
    PrecededByStaging,
}

/// One detected `git commit` invocation in a script or argument vector.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GitCommitCall {
    pub repo_dir: Option<PathBuf>,
    pub messages: Vec<String>,
    pub index_scope: CommitIndexScope,
    pub has_unresolved_args: bool,
}

impl GitCommitCall {
    fn merge(&mut self, mut other: Self) {
        self.has_unresolved_args |= other.has_unresolved_args;
        if self.repo_dir != other.repo_dir {
            self.repo_dir = None;
            self.has_unresolved_args = true;
        }
        if self.index_scope != other.index_scope {
            // A changing path list must still include worktree changes in the scan.
            if self.index_scope == CommitIndexScope::PrecededByStaging
                || other.index_scope == CommitIndexScope::PrecededByStaging
            {
                self.index_scope = CommitIndexScope::PrecededByStaging;
            } else {
                self.index_scope = CommitIndexScope::AllTracked;
                self.has_unresolved_args = true;
            }
        }
        if self.messages != other.messages {
            let known: HashSet<_> = self.messages.iter().collect();
            other.messages.retain(|msg| !known.contains(msg));
            self.messages.extend(other.messages);
        }
    }
}

/// Summary of `git` usage inside an approved command.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GitCommitIntent {
    pub invokes_git: bool,
    /// True iff at least one command is `git` and NO non-`git` sibling command exists.
    pub only_git: bool,
    /// Git arguments or the enclosing control flow could not be resolved statically.
    pub has_unresolved_git: bool,
    pub commits: Vec<GitCommitCall>,
}

/// Inspects a shell script AST for `git` invocations and `git commit` calls.
#[must_use]
pub fn inspect_git_script(script: &str) -> GitCommitIntent {
    inspect_git_script_with_env(script, &[])
}

/// Inspects a shell script AST with the resolved literal environment bindings from `broxy run`.
#[must_use]
pub fn inspect_git_script_with_env(script: &str, bindings: &[(String, String)]) -> GitCommitIntent {
    let mut state = Collector::default();
    let mut env = TaintEnv::default();
    for (name, value) in bindings {
        env.assign(name.clone(), Some(value.clone()), false, true);
    }
    let Some(tree) = parse_script(script) else {
        state.intent.has_unresolved_git = true;
        return state.finish();
    };
    state.walk(tree.root_node(), script, &mut env);
    state.finish()
}

/// Inspects a direct `argv` invocation for `git` usage and `git commit` calls.
#[must_use]
pub fn inspect_git_argv(argv: &[String]) -> GitCommitIntent {
    let mut state = Collector::default();
    let words: Vec<Word> = argv
        .iter()
        .map(|arg| Word::literal_argument(arg.as_str()))
        .collect();
    state.inspect_words(&words, &TaintEnv::default());
    state.finish()
}

#[derive(Default)]
struct Collector {
    intent: GitCommitIntent,
    saw_non_git: bool,
    saw_staging: bool,
    loop_replays: usize,
    loop_mode: flow::LoopMode,
    // Each parsed shell starts its byte offsets at zero. Include its invoking site.
    command_path: Vec<Range<usize>>,
    commit_sites: HashMap<Vec<Range<usize>>, usize>,
}

impl Collector {
    fn previous_call(&mut self) -> Option<&mut GitCommitCall> {
        let index = self.commit_sites.get(&self.command_path)?;
        self.intent.commits.get_mut(*index)
    }

    fn record_commit(&mut self, call: GitCommitCall) {
        if let Some(previous) = self.previous_call() {
            previous.merge(call);
            let unresolved = previous.has_unresolved_args;
            self.intent.has_unresolved_git |= unresolved;
        } else {
            self.commit_sites
                .insert(self.command_path.clone(), self.intent.commits.len());
            self.intent.has_unresolved_git |= call.has_unresolved_args;
            self.intent.commits.push(call);
        }
    }

    fn finish(mut self) -> GitCommitIntent {
        self.intent.only_git = self.intent.invokes_git && !self.saw_non_git;
        self.intent
    }

    fn assign(&mut self, node: Node<'_>, src: &str, env: &mut TaintEnv, exported: bool) {
        let Some(name) = node.child_by_field_name("name") else {
            return;
        };
        let word = node.child_by_field_name("value").map_or_else(
            || Word::literal_argument(""),
            |v| {
                flow::widen_writes(v, src, env);
                self.eval_word(v, src, env)
            },
        );
        env.bind(node_text(name, src).to_owned(), word.value, exported);
    }

    fn eval_word(&mut self, node: Node<'_>, src: &str, env: &TaintEnv) -> Word {
        evaluate(node, src, env, &mut |nested| {
            let mut sub = env.clone();
            self.children(nested, src, &mut sub);
            false
        })
    }

    fn command(&mut self, node: Node<'_>, src: &str, env: &mut TaintEnv) {
        // The parent can change during argument expansion. Only a prefix
        // assignment needs a separate snapshot for the invoked command.
        let mut child_env: Option<TaintEnv> = None;
        let mut words = Vec::new();
        let mut cursor = node.walk();
        for child in node.named_children(&mut cursor) {
            let kind = child.kind();
            let target = if kind == "command_name" {
                child.named_child(0).unwrap_or(child)
            } else {
                child
            };
            // Inspect every expansion, including extra nodes in a recovered name.
            let expansion = if kind == "command_name" && child.named_child_count() != 1 {
                child
            } else {
                target
            };
            if expansion.child_count() != 0 {
                let writes = flow::widen_writes(expansion, src, env);
                if let Some(local) = &mut child_env {
                    for name in writes {
                        local.widen_unknown(&name);
                    }
                }
            }
            match kind {
                "variable_assignment" => {
                    let local = child_env.get_or_insert_with(|| env.clone());
                    self.assign(child, src, local, true);
                }
                "comment" => {}
                kind if syntax::is_redirect(kind) => self.children(child, src, env),
                _ => words.push(self.eval_word(target, src, env)),
            }
        }
        self.command_path.push(node.byte_range());
        self.inspect_words(&words, child_env.as_ref().unwrap_or(env));
        self.command_path.pop();
    }

    fn inspect_words(&mut self, words: &[Word], env: &TaintEnv) {
        let (index, _) = executable(words);
        let Some((name, args)) = words.get(index..).and_then(<[_]>::split_first) else {
            return;
        };
        let Some(cmd) = name.literal().map(command_basename) else {
            self.saw_non_git = true;
            self.intent.has_unresolved_git = true;
            if let Some(call) = self.previous_call() {
                call.has_unresolved_args = true;
                self.saw_staging = true;
            }
            return;
        };
        if matches!(cmd, "sh" | "bash" | "zsh" | "dash" | "ash" | "ksh") {
            let opts = Options::parse(cmd, args);
            if opts.has(&["-c"])
                && let Some(nested) = opts
                    .operands
                    .first()
                    .and_then(|&i| args.get(i))
                    .and_then(Word::literal)
                && let Some(tree) = parse_script(nested)
            {
                let mut child = env.child_environment();
                self.walk(tree.root_node(), nested, &mut child);
                return;
            }
            self.saw_non_git = true;
            return;
        }
        if cmd != "git" {
            self.saw_non_git = true;
            return;
        }
        self.intent.invokes_git = true;
        self.inspect_git(args);
    }

    fn inspect_git(&mut self, args: &[Word]) {
        let global = Options::parse("git", args);
        let (repo_dir, unresolved_dir) = compose_repo_dirs(&global, args);
        if unresolved_dir {
            self.intent.has_unresolved_git = true;
        }
        let Some(&sub_idx) = global.operands.first() else {
            return;
        };
        let sub_word = args.get(sub_idx);
        let sub = sub_word.and_then(Word::literal);
        match sub {
            Some("commit") => {}
            Some(name) => {
                self.saw_staging |= matches!(name, "add" | "rm" | "mv" | "stage" | "update-index");
                return;
            }
            None => {
                self.intent.has_unresolved_git = true;
                self.saw_staging = true;
                if !sub_word.is_some_and(|word| word.may_be_literal("commit"))
                    && self.previous_call().is_none()
                {
                    return;
                }
            }
        }
        let sub_args = args.get(sub_idx + 1..).unwrap_or(&[]);
        let mut call = self.commit_call(sub_args, repo_dir);
        call.has_unresolved_args |= unresolved_dir || sub.is_none();
        self.record_commit(call);
    }

    fn commit_call(&self, sub_args: &[Word], repo_dir: Option<PathBuf>) -> GitCommitCall {
        let commit_opts = Options::parse("commit", sub_args);
        let mut messages = Vec::new();
        let mut unresolved = false;
        for flag in commit_opts
            .flags
            .iter()
            .filter(|f| matches!(f.name.as_str(), "-m" | "--message"))
        {
            match flag.value(sub_args) {
                Some(msg) => messages.push(msg.to_owned()),
                None => unresolved = true,
            }
        }
        let index_scope = if self.saw_staging {
            CommitIndexScope::PrecededByStaging
        } else if !commit_opts.operands.is_empty() {
            let mut paths = Vec::new();
            for &op_idx in &commit_opts.operands {
                match sub_args.get(op_idx).and_then(Word::literal) {
                    Some(p) => paths.push(p.to_owned()),
                    None => unresolved = true,
                }
            }
            CommitIndexScope::Paths(paths)
        } else if commit_opts.has(&["-a", "--all"]) {
            CommitIndexScope::AllTracked
        } else {
            CommitIndexScope::StagedOnly
        };
        GitCommitCall {
            repo_dir,
            messages,
            index_scope,
            has_unresolved_args: unresolved,
        }
    }
}

fn compose_repo_dirs(global: &Options, args: &[Word]) -> (Option<PathBuf>, bool) {
    let mut composed: Option<PathBuf> = None;
    let mut unresolved = false;
    for flag in global.flags.iter().filter(|f| f.name == "-C") {
        match flag.value(args) {
            Some(dir) => {
                composed = Some(match composed {
                    Some(base) => base.join(dir),
                    None => PathBuf::from(dir),
                });
            }
            None => unresolved = true,
        }
    }
    (composed, unresolved)
}
