use super::Terminal;

pub(super) fn print_hook_snippet(terminal: &mut dyn Terminal) {
    terminal.out_line(format_args!(concat!(
        "# .git/hooks/pre-commit\n",
        "#!/usr/bin/env sh\n",
        "exec broxy check --staged\n\n",
        "# .git/hooks/commit-msg\n",
        "#!/usr/bin/env sh\n",
        "exec broxy check --commit-msg \"$1\"\n\n",
        "# .git/hooks/pre-push (public repo privacy check)\n",
        "#!/usr/bin/env sh\n",
        "set -eu\n",
        "ZERO=0000000000000000000000000000000000000000\n",
        "TMP=$(mktemp)\n",
        "trap 'rm -f \"$TMP\"' EXIT\n",
        "while read -r _ local_sha _ remote_sha; do\n",
        "  [ \"$local_sha\" = \"$ZERO\" ] && continue\n",
        "  if [ \"$remote_sha\" = \"$ZERO\" ]; then\n",
        "    git log -p --no-color \"$local_sha\" --not --remotes > \"$TMP\"\n",
        "  else\n",
        "    git diff --no-color \"$remote_sha..$local_sha\" > \"$TMP\"\n",
        "  fi\n",
        "  broxy check --diff --privacy \"$TMP\"\n",
        "done"
    )));
}
