#!/bin/sh
# Stand-in C compiler and archiver for `ci-local.sh windows`. Clippy only type-checks
# and never links, so build scripts such as ring's just need their output files to exist.
out=
next=
for arg in "$@"; do
	if [ -n "$next" ]; then out=$arg; next=; continue; fi
	case $arg in
	-o) next=1 ;;
	-Fo* | /Fo*) out=${arg#?Fo} ;;
	-out:* | /OUT:* | /out:*) out=${arg#*:} ;;
	*.lib | *.a) [ -n "$out" ] || out=$arg ;;
	esac
done
[ -z "$out" ] || : >"$out"
