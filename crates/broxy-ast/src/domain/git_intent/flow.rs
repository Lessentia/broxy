//! Shell control flow for Git intent collection.

use super::{Collector, Node, TaintEnv, node_text, parse_script, syntax};
use std::collections::BTreeSet;

const MAX_LOOP_PASSES: usize = 8;
// Nested loops share this budget so their pass counts cannot multiply unchecked.
const MAX_LOOP_REPLAYS: usize = 256;

#[derive(Default, PartialEq, Eq)]
pub(super) enum LoopMode {
    #[default]
    Iterate,
    Widened,
}

fn binary_assignment(node: Node<'_>) -> bool {
    node.kind() == "binary_expression"
        && node.child_by_field_name("operator").is_some_and(|op| {
            matches!(
                op.kind(),
                "=" | "+=" | "-=" | "*=" | "/=" | "%=" | "**=" | "<<=" | ">>=" | "&=" | "^=" | "|="
            )
        })
}

fn write_target(node: Node<'_>) -> Option<Node<'_>> {
    if node.kind() == "for_statement" {
        return node.child_by_field_name("variable");
    }
    if node.kind() == "variable_assignment" {
        // A prefix assignment belongs to the command's environment.
        if node
            .parent()
            .is_some_and(|parent| parent.kind() == "command")
        {
            return None;
        }
        return node.child_by_field_name("name");
    }
    if !matches!(
        node.kind(),
        "postfix_expression" | "unary_expression" | "binary_expression"
    ) {
        return None;
    }
    let op = node.child_by_field_name("operator")?.kind();
    if matches!(node.kind(), "postfix_expression" | "unary_expression") && matches!(op, "++" | "--")
    {
        return node.named_child(0);
    }
    if binary_assignment(node) && (op != "=" || arithmetic_assignment(node)) {
        let left = node.child_by_field_name("left")?;
        // The parser groups a=b=c into (a=b)=c. This level writes b, and
        // collect_modified_vars recurses into a=b to record the write to a.
        if binary_assignment(left) {
            return left.child_by_field_name("right");
        }
        return Some(left);
    }
    None
}

fn arithmetic_test(node: Node<'_>) -> bool {
    node.kind() == "test_command" && node.child(0).is_some_and(|token| token.kind() == "((")
}

// The same binary '=' node is a comparison in [ ... ] and [[ ... ]].
fn arithmetic_assignment(node: Node<'_>) -> bool {
    let mut parent = node.parent();
    while let Some(scope) = parent {
        if scope.kind() == "test_command" {
            return arithmetic_test(scope);
        }
        if matches!(
            scope.kind(),
            "arithmetic_expansion" | "c_style_for_statement"
        ) {
            return true;
        }
        parent = scope.parent();
    }
    false
}

fn collect_modified_vars(node: Node<'_>, src: &str, names: &mut BTreeSet<String>) {
    // All write targets are child nodes. A leaf has neither a target nor a subtree.
    if node.child_count() == 0 {
        return;
    }
    if matches!(
        node.kind(),
        "subshell" | "command_substitution" | "process_substitution"
    ) {
        return;
    }
    // The test-command grammar can put compact i++ in a single shell word.
    // Use the arithmetic grammar for writes, keeping the original tree for calls.
    if arithmetic_test(node) {
        // The Bash scanner treats a lone underscore before '=' as a word.
        let script = format!("value=${}", node_text(node, src));
        if let Some(tree) = parse_script(&script)
            && let Some(value) = tree
                .root_node()
                .named_child(0)
                .and_then(|n| n.child_by_field_name("value"))
            && value.kind() == "arithmetic_expansion"
        {
            collect_modified_vars(value, &script, names);
            return;
        }
    }
    if let Some(target) = write_target(node) {
        let name = match target.child_by_field_name("name") {
            Some(base) => base,
            None => target,
        };
        names.insert(node_text(name, src).to_owned());
    }
    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        collect_modified_vars(child, src, names);
    }
}

pub(super) fn widen_writes(node: Node<'_>, src: &str, env: &mut TaintEnv) -> BTreeSet<String> {
    let mut names = BTreeSet::new();
    collect_modified_vars(node, src, &mut names);
    for name in &names {
        env.widen_unknown(name);
    }
    names
}

impl Collector {
    fn widened_loop(&mut self, node: Node<'_>, src: &str, env: &mut TaintEnv) {
        let names = widen_writes(node, src, env);
        *env = self.loop_pass(node, src, env);
        // Retain taint discovered on the last pass, but no new literal assumptions.
        for name in names {
            env.widen_unknown(&name);
        }
    }

    pub(super) fn walk(&mut self, node: Node<'_>, src: &str, env: &mut TaintEnv) {
        match node.kind() {
            "variable_assignment" => self.assign(node, src, env, false),
            "declaration_command" => {
                let export = node.child(0).is_some_and(|n| n.kind() == "export");
                let mut cursor = node.walk();
                for child in node.named_children(&mut cursor) {
                    if child.kind() == "variable_assignment" {
                        self.assign(child, src, env, export);
                    } else if child.kind() != "comment" {
                        self.walk(child, src, env);
                    }
                }
            }
            "command" if syntax::bare_arithmetic(node) => {
                self.saw_non_git = true;
                self.children(node, src, env);
            }
            "command" => self.command(node, src, env),
            "ERROR" => self.incomplete(node, src, env),
            "arithmetic_expansion" | "test_command" => {
                let standalone = arithmetic_test(node);
                self.saw_non_git |= standalone;
                if standalone || node.kind() == "arithmetic_expansion" {
                    widen_writes(node, src, env);
                }
                self.children(node, src, env);
            }
            "if_statement" => {
                let taken = self.taken_branches(node, src, env);
                *env = taken.join(env);
            }
            "case_statement" => self.case_statement(node, src, env),
            "for_statement" | "c_style_for_statement" | "while_statement" | "until_statement" => {
                self.loop_statement(node, src, env);
            }
            "subshell" | "command_substitution" | "process_substitution" => {
                let mut sub = env.clone();
                self.children(node, src, &mut sub);
            }
            "comment" => {}
            _ => self.children(node, src, env),
        }
    }

    // Return the taken arms. Keep the fallthrough (including condition effects
    // and any else body) in env. Git calls and staging accumulate on self.
    fn taken_branches(&mut self, node: Node<'_>, src: &str, env: &mut TaintEnv) -> TaintEnv {
        let mut cursor = node.walk();
        let mut parts = node.children(&mut cursor);
        for part in parts.by_ref().take_while(|part| part.kind() != "then") {
            if part.is_named() {
                self.walk(part, src, env);
            }
        }
        let mut joined = env.clone();
        for part in parts.filter(|part| part.is_named()) {
            if part.kind() == "elif_clause" {
                let branch = self.taken_branches(part, src, env);
                joined = joined.join(&branch);
            } else if part.kind() == "else_clause" {
                self.children(part, src, env);
            } else {
                self.walk(part, src, &mut joined);
            }
        }
        joined
    }

    fn case_statement(&mut self, node: Node<'_>, src: &str, env: &mut TaintEnv) {
        self.walk_field(node, "value", src, env);
        if node.has_error() {
            self.incomplete_case(node, src, env);
            return;
        }
        let mut exits: Option<TaintEnv> = None;
        let mut forced = None;
        let mut matching = Some(env.clone());
        let mut cursor = node.walk();
        let mut items = node
            .named_children(&mut cursor)
            .filter(|item| item.kind() == "case_item")
            .peekable();
        while let Some(item) = items.next() {
            let mut branch = match (&matching, forced.take()) {
                (Some(base), Some(entry)) => base.join(&entry),
                (Some(base), None) => base.clone(),
                (None, Some(entry)) => entry,
                (None, None) => break,
            };
            if item
                .children_by_field_name("value", &mut item.walk())
                .any(|pattern| node_text(pattern, src) == "*")
            {
                matching = None;
            }
            self.children(item, src, &mut branch);
            if let Some(token) = item.child_by_field_name("fallthrough") {
                // ;& enters the next arm directly. ;;& can skip any number of patterns.
                if token.kind() == ";&" && items.peek().is_some() {
                    forced = Some(branch);
                    continue;
                }
                if token.kind() == ";;&" {
                    // Only paths still unmatched at esac can exit without another arm.
                    matching = Some(match matching {
                        Some(base) => base.join(&branch),
                        None => branch,
                    });
                    continue;
                }
            }
            exits = Some(match exits {
                Some(paths) => paths.join(&branch),
                None => branch,
            });
        }
        if let Some(paths) = exits {
            *env = match matching {
                Some(unmatched) => paths.join(&unmatched),
                None => paths,
            };
        } else if let Some(unmatched) = matching {
            *env = unmatched;
        }
    }

    fn loop_statement(&mut self, node: Node<'_>, src: &str, env: &mut TaintEnv) {
        // The word list and C-style initializer run once, even for zero iterations.
        self.walk_field(node, "value", src, env);
        self.walk_field(node, "initializer", src, env);
        // Nested loops in a final pass must not start another series of replays.
        if self.loop_mode == LoopMode::Widened {
            self.widened_loop(node, src, env);
            return;
        }
        for pass in 1..=MAX_LOOP_PASSES {
            let staged = self.saw_staging;
            let joined = self.loop_pass(node, src, env);
            if joined == *env && staged == self.saw_staging {
                return;
            }
            *env = joined;
            if pass == MAX_LOOP_PASSES || self.loop_replays >= MAX_LOOP_REPLAYS {
                self.intent.has_unresolved_git = true;
                self.loop_mode = LoopMode::Widened;
                self.widened_loop(node, src, env);
                self.loop_mode = LoopMode::Iterate;
                return;
            }
            self.loop_replays += 1;
        }
    }

    fn loop_pass(&mut self, node: Node<'_>, src: &str, entry: &TaintEnv) -> TaintEnv {
        let mut next = entry.clone();
        self.walk_field(node, "condition", src, &mut next);
        // A failed condition can change bindings without executing the body.
        let exits = entry.join(&next);
        if let Some(var) = node.child_by_field_name("variable") {
            next.widen_unknown(node_text(var, src));
        }
        self.walk_field(node, "body", src, &mut next);
        self.walk_field(node, "update", src, &mut next);
        exits.join(&next)
    }

    fn walk_field(&mut self, node: Node<'_>, field: &str, src: &str, env: &mut TaintEnv) {
        let mut cursor = node.walk();
        for part in node.children_by_field_name(field, &mut cursor) {
            if !part.is_named() {
                continue;
            }
            if node.kind() == "c_style_for_statement" && field != "body" {
                // C-style assignments evaluate arithmetic, not literal shell words.
                widen_writes(part, src, env);
                self.children(part, src, &mut env.clone());
            } else {
                self.walk(part, src, env);
            }
        }
    }

    pub(super) fn children(&mut self, node: Node<'_>, src: &str, env: &mut TaintEnv) {
        let mut cursor = node.walk();
        for child in node.named_children(&mut cursor) {
            self.walk(child, src, env);
        }
    }
}
