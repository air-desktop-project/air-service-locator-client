#!/usr/bin/env bash
#
# check-paquet-guardian — ce qu'on installera en root chez quelqu'un d'autre,
# version gardien : le paquet se construit, dépend d'`ipset`, pose exactement
# un binaire, deux unités système désactivées et sa licence ; les unités ne
# tournent PAS en root (C21) ; le seul script de mainteneur est un `prerm`
# d'une ligne `exec` vers le binaire (C22) ; et ce qu'il pose s'exécute.
# Calqué sur `check-paquet.sh`.
set -euo pipefail

racine=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
cd "$racine"

fautes=0
rate() { printf '\nÉCHEC : %s\n' "$*" >&2; fautes=$((fautes + 1)); }

if ! command -v dpkg-deb > /dev/null 2>&1 || ! command -v dpkg-shlibdeps > /dev/null 2>&1; then
    echo "IGNORÉ : dpkg-dev est absent ; ce contrôle n'a RIEN éprouvé (il tourne en CI)." >&2
    exit 0
fi

essai=$(mktemp -d)
trap 'rm -rf "$essai"' EXIT
version=$(sed -n '/^\[workspace\.package\]/,/^\[/{s/^version = "\(.*\)"$/\1/p;}' Cargo.toml | head -1)
machine=$(dpkg --print-architecture)

echo "check-paquet-guardian — le paquet du gardien des ouvertures"

if ! ./scripts/paquet-guardian.sh --output "$essai" > "$essai/construction" 2>&1; then
    rate "la construction échoue :
$(tail -20 "$essai/construction")"
    exit 1
fi
paquet="$essai/asl-guardian_${version}_${machine}.deb"
[ -f "$paquet" ] || { rate "pas de $(basename "$paquet")"; exit 1; }

dpkg-deb --info "$paquet" > "$essai/control" || rate "\`dpkg-deb --info\` refuse le paquet"
grep -q '^ Depends: .*libc6' "$essai/control" || rate "les dépendances ne portent pas la libc"
grep -q '^ Depends: .*ipset' "$essai/control" || rate "le paquet ne dépend pas d'ipset"
[ "$(dpkg-deb --field "$paquet" Package)" = "asl-guardian" ] || rate "le paquet ne s'appelle pas asl-guardian"
[ "$(dpkg-deb --field "$paquet" Version)" = "$version" ] || rate "la version du paquet n'est pas $version"

dpkg-deb --contents "$paquet" > "$essai/contenu"
awk '$1 !~ /^d/ { print $NF }' "$essai/contenu" | sort > "$essai/fichiers"
printf '%s\n' ./usr/lib/systemd/system/asl-guardian-sets.service \
    ./usr/lib/systemd/system/asl-guardian.service ./usr/sbin/asl-guardian \
    ./usr/share/doc/asl-guardian/copyright | sort > "$essai/attendus"
cmp -s "$essai/attendus" "$essai/fichiers" || rate "le paquet ne pose pas exactement ce qu'on attend :
$(diff "$essai/attendus" "$essai/fichiers" | sed 's/^/    /')"
grep -q '\.wants/' "$essai/contenu" && rate "un lien .wants/ — le paquet activerait une unité"
grep -q ' \./etc/' "$essai/contenu" && rate "quelque chose sous /etc — à l'exploitant"

install -d "$essai/CONTROLE" "$essai/deballe"
dpkg-deb --control "$paquet" "$essai/CONTROLE"
# C22 : aucun script, sauf le `prerm`, et lui réduit à un `exec`.
for script in preinst postinst postrm config triggers; do
    [ -e "$essai/CONTROLE/$script" ] && rate "le paquet porte un \`$script\` (C22)"
done
if [ -e "$essai/CONTROLE/prerm" ]; then
    cmp -s paquet/prerm "$essai/CONTROLE/prerm" || rate "le prerm empaqueté diffère de paquet/prerm"
    [ "$(wc -l < "$essai/CONTROLE/prerm")" -eq 2 ] || rate "le prerm n'a pas exactement deux lignes (C22)"
    [ "$(sed -n 1p "$essai/CONTROLE/prerm")" = '#!/bin/sh' ] || rate "le prerm ne commence pas par #!/bin/sh"
    sed -n 2p "$essai/CONTROLE/prerm" | grep -qE '^exec /usr/sbin/asl-guardian --remove-hook "\$@"$' \
        || rate "la seconde ligne du prerm n'est pas un exec vers /usr/sbin/asl-guardian (C22)"
else
    rate "pas de prerm : retirer le paquet laisserait l'accroche dans ufw (G1)"
fi
dpkg-deb --extract "$paquet" "$essai/deballe"
for unite in asl-guardian.service asl-guardian-sets.service; do
    cmp -s "paquet/$unite" "$essai/deballe/usr/lib/systemd/system/$unite" \
        || rate "l'unité $unite empaquetée diffère de paquet/$unite"
done
# C21 : non root, la seule capacité nécessaire, et un binaire au bout.
for unite in asl-guardian.service asl-guardian-sets.service; do
    fichier="paquet/$unite"
    grep -qx 'DynamicUser=yes' "$fichier" || rate "$unite ne tourne pas sous un utilisateur dynamique (C21)"
    grep -qE '^User=(root|0)$' "$fichier" && rate "$unite tourne en root (C21)"
    grep -qx 'AmbientCapabilities=CAP_NET_ADMIN' "$fichier" || rate "$unite ne reçoit pas CAP_NET_ADMIN seule (C21)"
    grep -qx 'CapabilityBoundingSet=CAP_NET_ADMIN' "$fichier" || rate "$unite n'est pas bornée à CAP_NET_ADMIN (C21)"
    grep -E '^Exec' "$fichier" | grep -qvE '^Exec[A-Za-z]*=/usr/sbin/asl-guardian( |$)' \
        && rate "$unite lance autre chose que /usr/sbin/asl-guardian (C22)"
done

"$essai/deballe/usr/sbin/asl-guardian" --version > "$essai/version" 2>&1 \
    || rate "\`asl-guardian --version\` échoue"
grep -qx "asl-guardian $version" "$essai/version" \
    || rate "\`asl-guardian --version\` dit « $(cat "$essai/version") »"
"$essai/deballe/usr/sbin/asl-guardian" --help | grep -q -- '--install-hook' \
    || rate "\`asl-guardian --help\` ne dit pas --install-hook"

if [ "$fautes" -ne 0 ]; then
    printf '\nÉCHEC : %s contrôle(s) du paquet du gardien n'"'"'ont pas passé.\n' "$fautes" >&2
    exit 1
fi
printf '\nOK : asl-guardian_%s_%s.deb — un binaire, deux unités désactivées et non root,\n' "$version" "$machine"
printf '     ipset, un prerm réduit à un exec.\n'
