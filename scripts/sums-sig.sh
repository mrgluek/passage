#!/bin/sh
# Sign or verify SHA256SUMS with an OpenSSH signature.
#   sums-sig.sh sign   <private-key> <SHA256SUMS>                  writes SHA256SUMS.sig
#   sums-sig.sh verify <allowed_signers> <SHA256SUMS> [SHA256SUMS.sig]
set -eu

ns=passage-release
id=passage-release

case "${1:-}" in
sign)
	[ $# -eq 3 ] || { echo "usage: $0 sign <private-key> <SHA256SUMS>" >&2; exit 2; }
	rm -f "$3.sig"
	ssh-keygen -Y sign -q -f "$2" -n "$ns" "$3"
	;;
verify)
	[ $# -ge 3 ] || { echo "usage: $0 verify <allowed_signers> <SHA256SUMS> [sig]" >&2; exit 2; }
	sig=${4:-$3.sig}
	ssh-keygen -Y verify -f "$2" -I "$id" -n "$ns" -s "$sig" < "$3"
	;;
*)
	echo "usage: $0 sign|verify ..." >&2
	exit 2
	;;
esac
