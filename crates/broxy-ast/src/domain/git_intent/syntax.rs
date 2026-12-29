//! Adapt tree-sitter-bash's ambiguous arithmetic and incomplete case trees.

use super::{Collector, Node, TaintEnv, node_text};
use tree_sitter::{Parser, Tree};

pub(super) fn parse_script(script: &str) -> Option<Tree> {
    let mut parser = Parser::new();
    parser
        .set_language(&tree_sitter_bash::LANGUAGE.into())
        .ok()?;
    let tree = parser.parse(script, None)?;
    if tree.root_node().has_error() && script.contains(";&") {
        let mut repaired = None;
        repair_case_ends(tree.root_node(), script, &mut repaired);
        if let Some(text) = repaired {
            return parser.parse(text, None);
        }
    }
    Some(tree)
}

fn before_esac(mut tail: &str) -> bool {
    loop {
        let next = tail.trim_ascii_start();
        if let Some(rest) = next
            .strip_prefix("\\\n")
            .or_else(|| next.strip_prefix("\\\r\n"))
        {
            tail = rest;
        } else if next.starts_with('#') {
            let Some((_, rest)) = next.split_once('\n') else {
                return false;
            };
            tail = rest;
        } else {
            tail = next;
            break;
        }
    }
    let Some(rest) = tail.strip_prefix("esac") else {
        return false;
    };
    rest.chars()
        .next()
        .is_none_or(|c| c.is_ascii_whitespace() || ";&|)<>`".contains(c))
}

// In 0.23.3 last_case_item accepts only ;;. At esac there is no next arm
// to enter or retry. Keep byte offsets intact for node_text and commit sites.
fn repair_case_ends(node: Node<'_>, src: &str, repaired: &mut Option<String>) {
    if node.kind() == "case_item"
        && let Some(end) = node.child_by_field_name("fallthrough")
        && !end.is_missing()
        && src.get(end.end_byte()..).is_some_and(before_esac)
    {
        let replacement = if end.kind() == ";;&" { ";; " } else { ";;" };
        repaired
            .get_or_insert_with(|| src.to_owned())
            .replace_range(end.byte_range(), replacement);
    }
    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        repair_case_ends(child, src, repaired);
    }
}

pub(super) fn is_redirect(kind: &str) -> bool {
    matches!(
        kind,
        "file_redirect" | "herestring_redirect" | "heredoc_redirect"
    )
}

// A standalone (( ... )) can be a command_name. $(( ... )) in the same
// position really is a dynamic executable and must still go through command.
pub(super) fn bare_arithmetic(node: Node<'_>) -> bool {
    let Some(name) = node.child_by_field_name("name") else {
        return false;
    };
    let Some(expr) = name.named_child(0) else {
        return false;
    };
    name.kind() == "command_name"
        && expr.kind() == "arithmetic_expansion"
        && expr.child(0).is_some_and(|open| open.kind() == "((")
        && node
            .named_children(&mut node.walk())
            .all(|child| child == name || child.kind() == "comment" || is_redirect(child.kind()))
}

impl Collector {
    pub(super) fn incomplete_case(&mut self, node: Node<'_>, src: &str, env: &mut TaintEnv) {
        self.intent.has_unresolved_git = true;
        self.saw_non_git = true;
        let value = node.child_by_field_name("value");
        let mut merged = env.clone();
        // Recovery may put calls outside case_item. Each arm can match directly
        // or inherit writes through fallthrough, so retain both paths.
        for child in node.named_children(&mut node.walk()) {
            if Some(child) == value {
                continue;
            }
            let mut branch = merged.clone();
            self.walk(child, src, &mut branch);
            merged = merged.join(&branch);
        }
        *env = merged;
    }

    pub(super) fn incomplete(&mut self, node: Node<'_>, src: &str, env: &mut TaintEnv) {
        self.intent.has_unresolved_git = true;
        self.saw_non_git = true;
        let mut branch = env.clone();
        // An ERROR can contain only loose words. Reparse that fragment once,
        // accepting only a complete tree to avoid recursive error recovery.
        let text = node_text(node, src);
        if node
            .named_children(&mut node.walk())
            .any(|n| n.kind() == "word")
            && let Some(tree) = parse_script(text)
            && !tree.root_node().has_error()
        {
            self.command_path.push(node.byte_range());
            self.walk(tree.root_node(), text, &mut branch);
            self.command_path.pop();
        } else {
            self.children(node, src, &mut branch);
        }
        *env = env.join(&branch);
    }
}
