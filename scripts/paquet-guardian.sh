#!/usr/bin/env bash
#
# Construit le paquet Debian du gardien des ouvertures, `asl-guardian`
# (`guardian.md` du dépôt serveur, décision 113).
#
# **UN PAQUET À PART D'`asl`, ET C'EST VOULU.** `asl` est un outil
# d'utilisateur (`scripts/paquet.sh`) ; le gardien EST un service système,
# justifié par C21 : il tient le pare-feu de toute la machine, avec
# `CAP_NET_ADMIN`. Il ne tourne pas en root — un utilisateur dynamique et
# cette seule capacité. Qui installe `asl` n'installe pas un service système
# sans le savoir.
#
# Ce que le paquet pose, et rien d'autre :
#
#   — `/usr/sbin/asl-guardian` (un outil d'administration : `sbin`) ;
#   — deux unités SYSTÈME, sous `/usr/lib/systemd/system/` et DÉSACTIVÉES :
#     `asl-guardian.service` (le gardien) et `asl-guardian-sets.service` (les
#     ensembles, avant ufw). L'exploitant fait, une fois :
#         asl-guardian --install-hook && systemctl enable --now asl-guardian
#   — sa licence.
#
# **UN SEUL SCRIPT DE MAINTENEUR, ET IL NE FAIT RIEN LUI-MÊME** (C22) : le
# `prerm`, une ligne `exec /usr/sbin/asl-guardian --remove-hook "$@"`. Retirer
# le paquet sans retirer l'accroche laisserait ufw sans ensembles au
# démarrage suivant (G1, décision 112) ; c'est le BINAIRE qui décide — une
# mise à jour garde tout, un retrait défait tout. Poser l'accroche reste un
# geste de l'exploitant (`--install-hook`). Le paquet dépend d'`ipset`.
#
# Usage :
#   paquet-guardian.sh [--output <dossier>] [--no-build] [--version <v>]
set -euo pipefail

depot=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
cd "$depot"

version=$(sed -n '/^\[workspace\.package\]/,/^\[/{s/^version = "\(.*\)"$/\1/p;}' Cargo.toml | head -1)
sortie="."
construire=1
architecture=$(dpkg --print-architecture 2>/dev/null || echo amd64)

while [ $# -gt 0 ]; do
    case "$1" in
        --version) version="${2-}"; shift 2 ;;
        --output) sortie="${2-}"; shift 2 ;;
        --no-build) construire=0; shift ;;
        --help|-h)
            sed -n '3,24p' "$0" | sed 's/^# \{0,1\}//'
            exit 0 ;;
        *) echo "paquet-guardian.sh : option inconnue : $1" >&2; exit 2 ;;
    esac
done

dit() { printf '  %s\n' "$*"; }
titre() { printf '\n── %s %s\n' "$1" "$(printf '─%.0s' $(seq 1 $((70 - ${#1}))))"; }

titre "contrôles préalables"
for outil in dpkg-deb dpkg-shlibdeps; do
    if ! command -v "$outil" > /dev/null 2>&1; then
        echo "paquet-guardian.sh : \`$outil\` est absent — il vient du paquet \`dpkg-dev\`" >&2
        exit 1
    fi
done
if [ -z "$version" ]; then
    echo "paquet-guardian.sh : aucune version lue dans [workspace.package] de Cargo.toml" >&2
    exit 1
fi
dit "dpkg-deb et dpkg-shlibdeps sont là ; version $version"

if [ "$construire" -eq 1 ]; then
    titre "construction"
    cargo build --release -p asl-guardian --locked
    dit "binaire construit en release"
fi

if [ ! -x target/release/asl-guardian ]; then
    echo "paquet-guardian.sh : target/release/asl-guardian est absent" >&2
    exit 1
fi

arbre=$(mktemp -d)
trap 'rm -rf "$arbre"' EXIT

titre "arborescence"
install -D -m 0755 target/release/asl-guardian "$arbre/usr/sbin/asl-guardian"
install -d -m 0755 "$arbre/usr/share/doc/asl-guardian"
install -m 0644 LICENSE "$arbre/usr/share/doc/asl-guardian/copyright"
for unite in asl-guardian.service asl-guardian-sets.service; do
    install -D -m 0644 "paquet/$unite" "$arbre/usr/lib/systemd/system/$unite"
done
dit "binaire, licence, deux unités système — posées, pas activées"

titre "dépendances, calculées et non devinées"
install -d -m 0755 "$arbre/debian"
printf 'Source: asl-guardian\n\nPackage: asl-guardian\nArchitecture: any\n' \
    > "$arbre/debian/control"
if ! depends=$(cd "$arbre" && dpkg-shlibdeps -O --ignore-missing-info \
    usr/sbin/asl-guardian 2>"$arbre/debian/plainte" \
    | sed 's/^shlibs:[A-Za-z]*=//'); then
    echo "paquet-guardian.sh : \`dpkg-shlibdeps\` a refusé :" >&2
    sed 's/^/    /' "$arbre/debian/plainte" >&2
    exit 1
fi
rm -rf "$arbre/debian"
if [ -z "$depends" ]; then
    echo "paquet-guardian.sh : aucune dépendance calculée — c'est invraisemblable" >&2
    exit 1
fi
# `ipset` : le gardien l'appelle (`ipset restore`), et l'accroche le nomme.
depends="$depends, ipset"
dit "$depends"

titre "métadonnées"
install -d -m 0755 "$arbre/DEBIAN"
taille=$(du -sk --exclude=DEBIAN "$arbre" | cut -f1)
cat > "$arbre/DEBIAN/control" <<CONTROL
Package: asl-guardian
Version: $version
Section: net
Priority: optional
Architecture: $architecture
Depends: $depends
Installed-Size: $taille
Maintainer: Thierry Delhaise <thierry.delhaise@gmail.com>
Homepage: https://github.com/air-desktop-project/air-service-locator-client
Description: tenir le pare-feu ouvert a ce dont air-service-locator a besoin
 Le gardien des ouvertures d'air-service-locator : il tient dans le pare-feu
 de la machine (ufw, par deux ensembles ipset) les ouvertures declarees dans
 /etc/asl/openings.d, dites en portee - "anywhere", "local-network" - et
 jamais en adresse, et recalcule la portee a chaque changement du reseau,
 a commencer par le changement de prefixe de la box.
 .
 Les unites asl-guardian et asl-guardian-sets sont posees desactivees :
 "asl-guardian --install-hook" pose l'accroche dans ufw, une fois, et
 "systemctl enable --now asl-guardian" lance le gardien, sous un utilisateur
 dynamique avec CAP_NET_ADMIN seulement. Retirer le paquet defait tout ; une
 mise a jour garde l'accroche et les ensembles.
CONTROL
# **LE `prerm` EST CELUI DU DÉPÔT, TEL QUEL** : deux lignes, un `exec`.
install -m 0755 paquet/prerm "$arbre/DEBIAN/prerm"
dit "control, et prerm : exec /usr/sbin/asl-guardian --remove-hook"

titre "assemblage"
chmod 0755 "$arbre"
mkdir -p "$sortie"
nom="$sortie/asl-guardian_${version}_${architecture}.deb"
dpkg-deb --root-owner-group --build "$arbre" "$nom" > /dev/null
dit "$nom"

printf '\nOK : %s (%s)\n' "$nom" "$(du -h "$nom" | cut -f1)"
