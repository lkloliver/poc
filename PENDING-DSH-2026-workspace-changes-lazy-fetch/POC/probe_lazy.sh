#!/bin/bash
set -u
B=$(mktemp -d /tmp/dsh-c048-probe-XXXXXX)
cd "$B" || exit 1
git init -q
git config user.email p@example.invalid
git config user.name probe
echo hello > f.txt
git add f.txt; git commit -qm init
git config remote.origin.url "$B/nowhere.git"
git config remote.origin.promisor true
git config remote.origin.partialclonefilter blob:none
M=$(printf 'c048-missing' | git hash-object --stdin)
mkdir -p ex
cat > ex/git-upload-pack <<'EOF'
#!/bin/sh
echo UPLOAD_RAN >> "$MARKER"
echo UPLOAD_RAN
exit 1
EOF
chmod +x ex/git-upload-pack
git update-index --add --cacheinfo 100644,$M,ghost.txt || echo update_index_failed
git update-index --skip-worktree ghost.txt || true
before=$(git rev-parse 'HEAD^{tree}')
after=$(git write-tree) || echo write_tree_failed
echo before=$before after=$after missing=$M
export MARKER=$B/marker GIT_EXEC_PATH=$B/ex GIT_TERMINAL_PROMPT=0 GIT_CONFIG_COUNT=0 HOME=$B
git diff-tree -r -M -z --numstat $before $after >/tmp/c048-probe-diff.out 2>/tmp/c048-probe-diff.err
rc=$?
echo diff_rc=$rc marker=$([ -f $B/marker ] && cat $B/marker || echo none)
tail -5 /tmp/c048-probe-diff.err
echo now-disable
export GIT_NO_LAZY_FETCH=1
rm -f $B/marker
git diff-tree -r -M -z --numstat $before $after >/dev/null 2>/tmp/c048-probe-diff2.err
echo disable_rc=$? marker=$([ -f $B/marker ] && cat $B/marker || echo none)
tail -3 /tmp/c048-probe-diff2.err
rm -rf "$B"
