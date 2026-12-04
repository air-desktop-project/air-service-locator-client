# shellcheck shell=bash
# cible-fuzz — la cible de compilation de `fuzz/`, déduite de la machine.
#
# Sourcé par `check-fuzz.sh` et `check-compile.sh`, pour qu'ils nomment la MÊME
# cible : deux scripts qui en choisiraient deux différentes donneraient deux
# réponses à la même question.
#
# # POURQUOI NOMMER LA CIBLE, ET POURQUOI LA DÉDUIRE
#
# Nommée : `cargo-fuzz` 0.13.2 choisit musl par défaut, dont la libc statique est
# INCOMPATIBLE avec le sanitizer. Le job passait en local et échouait en CI, à la
# seule faveur d'un écart de version de l'outil.
#
# Déduite : jusqu'au 2026-12-04, elle était écrite en dur
# (`x86_64-unknown-linux-gnu`). Sur `neon` (aarch64), cette cible n'est pas
# installée : le fuzz ne compilait pas, alors qu'ASL doit tourner sur ARM.
# Décision du BDFL du 2026-12-04 : le fuzz se compile sur la cible `-gnu` de
# l'architecture de la machine. Une cible de fuzz pour les plateformes de
# `linux-air` viendra plus tard ; ce n'est pas celle-ci.
#
# # CE QUI EST REFUSÉ
#
# Sous Linux, une architecture autre que x86_64 ou aarch64 est refusée, en le
# disant : les deux arches tier-1 d'Air sont les seules éprouvées.
#
# Hors Linux (macOS), le fuzz ne s'EXÉCUTE pas (le sanitizer et libFuzzer visent
# Linux). `check-compile.sh` y vérifie seulement que `fuzz/` compile, pour la
# cible Linux x86_64, comme avant : la variable `CIBLE_FUZZ_HORS_LINUX` le dit.

case "$(uname -s)/$(uname -m)" in
    Linux/x86_64)  CIBLE_DE_COMPILATION="x86_64-unknown-linux-gnu" ;;
    Linux/aarch64) CIBLE_DE_COMPILATION="aarch64-unknown-linux-gnu" ;;
    Linux/*)
        echo "ÉCHEC : architecture $(uname -m) — le fuzz n'est éprouvé que sur x86_64 et aarch64." >&2
        exit 1
        ;;
    *)
        # Hors Linux : compilation seule, pour la cible Linux x86_64.
        CIBLE_DE_COMPILATION="x86_64-unknown-linux-gnu"
        CIBLE_FUZZ_HORS_LINUX=1
        ;;
esac
export CIBLE_DE_COMPILATION CIBLE_FUZZ_HORS_LINUX
