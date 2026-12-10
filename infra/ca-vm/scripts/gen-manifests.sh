#!/bin/sh
# (Re)generates the integrity manifest of the ejbca container from its integrity.list.
# Run it after every intended change of services/ejbca/config, then restart ejbca.
# (The native services of the VM use common/integrity/vm-install.sh: ./provision.sh config.)
set -eu
cd "$(dirname "$0")/.."
dir=services/ejbca
mkdir -p "$dir/integrity"
sh ../common/integrity/integrity.sh generate secrets/integrity_key_ejbca "$dir/integrity.list" "$dir" "$dir/integrity/MANIFEST"
