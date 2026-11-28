#!/usr/bin/env bash
#
# check-repli — le repli aux racines, de bout en bout, contre le VRAI serveur.
# (Décision 113.)
#
# # POURQUOI CETTE BARRIÈRE EXISTE
#
# Les essais d'`asl-client-tokio` et d'`asl-cli` éprouvent le client contre un
# banc : une vraie poignée de main, une sémantique feinte. Le repli, lui, est
# une conversation entre trois parties — une racine qui renvoie (`421`), un
# annuaire local qui se tait puis revient, un domaine dont le réglage
# (`roots_fallback`) décide — et un banc ne dirait que ce que nous CROYONS
# que la racine répond. Celle-ci fait tourner une vraie racine et un vrai
# annuaire local, à la révision serveur que ce dépôt épingle, et y lance
# `asl echo` et l'attache d'`asl-client-tokio`
# (`crates/asl-cli/tests/repli_bout_en_bout.rs`).
#
# # LA RÉVISION EST CELLE DU MANIFESTE, ET D'AUCUN AUTRE ENDROIT
#
# Le SHA est relu dans `Cargo.toml` (la ligne d'`asl-api`) : avancer la
# dépendance serveur avance le binaire éprouvé, et les deux ne peuvent pas
# diverger. Le binaire est construit par `cargo install --locked`, avec le
# verrou du dépôt serveur, sous `target/asl-server-<sha>/` — une seconde
# exécution le réutilise.
#
# `ASL_SERVER_BIN` déjà posé court-circuite la construction : c'est pour
# éprouver un binaire qu'on a sous la main, et le script dit lequel.
#
# **Il faut le réseau** (GitHub, pour le dépôt serveur) : c'est pourquoi elle
# n'est pas dans `check-tout.sh`, et tourne dans son propre job de CI.
#
# **Le serveur refuse root (C8)** : lancée en root, cette barrière échoue, et
# c'est le serveur qui le dit.

set -euo pipefail

cd "$(dirname "$0")/.."

echo 'check-repli — le repli aux racines contre une vraie racine (décision 113)'
echo

depot=https://github.com/air-desktop-project/air-service-locator-server
rev=$(sed -n 's/^asl-api = .*rev = "\([0-9a-f]*\)".*/\1/p' Cargo.toml)
if [ -z "$rev" ]; then
    echo 'ÉCHEC : la révision serveur ne se lit pas dans Cargo.toml (ligne `asl-api`).'
    exit 1
fi

if [ -z "${ASL_SERVER_BIN:-}" ]; then
    racine="target/asl-server-$rev"
    if [ ! -x "$racine/bin/asl-server" ]; then
        echo "construction d'asl-server à $rev…"
        cargo install --git "$depot" --rev "$rev" --locked --root "$racine" asl-server
    fi
    ASL_SERVER_BIN="$PWD/$racine/bin/asl-server"
fi
export ASL_SERVER_BIN

echo "serveur : $("$ASL_SERVER_BIN" --version) — $ASL_SERVER_BIN"
echo

if cargo test -p asl-cli --test repli_bout_en_bout --locked -- --ignored --nocapture; then
    echo
    echo "OK : le repli aux racines tient contre asl-server à $rev."
else
    echo
    echo "ÉCHEC : le repli aux racines ne tient pas contre asl-server à $rev."
    exit 1
fi
