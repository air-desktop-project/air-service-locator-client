//! **`asl-guardian` — LE GARDIEN DES OUVERTURES** (`guardian.md`, décision 113).
//!
//! Tout le service est tributaire du pare-feu des machines : une sonde que le
//! pare-feu jette, un annuaire local qu'il ferme, et la machine est « partie »
//! sans que rien ne dise pourquoi. Le gardien tient dans le pare-feu ce que
//! les services déclarés demandent, **dit en portée, jamais en adresse** — et
//! recalcule la portée à chaque changement du réseau, à commencer par le
//! changement de préfixe de la box.
//!
//! # CE QUE FAIT CETTE PREMIÈRE BRIQUE (B)
//!
//! - les ouvertures permanentes de `/etc/asl/openings.d/*.conf`, portées
//!   `anywhere` et `local-network` ;
//! - le réseau local suivi en continu (`reseau.rs`), avec une grâce pour
//!   l'ancien préfixe ;
//! - deux ensembles `ipset` tenus à jour par échange atomique
//!   (`ensembles.rs`), et une accroche posée UNE fois dans ufw
//!   (`accroche.rs`).
//!
//! Les déclarations par socket des composants d'asl, les portées `roots`,
//! `peer` et `directory`, nftables natif, firewalld, macOS et la box viennent
//! ensuite (`guardian.md` §9).
//!
//! # LA GRAMMAIRE EST EN ANGLAIS, LES MESSAGES EN FRANÇAIS
//!
//! Comme `asl` et `asl-server`. Aucun analyseur d'arguments tiers : la
//! grammaire tient en quelques lignes.

#![forbid(unsafe_code)]
// Hors Linux, seule la grammaire sert : le reste est écarté par `cfg`, et
// paraîtrait mort.
#![cfg_attr(not(target_os = "linux"), allow(dead_code))]

mod accroche;
mod ensembles;
mod ouvertures;
mod reseau;
#[cfg(target_os = "linux")]
mod systeme;

use std::collections::BTreeSet;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

const AIDE: &str = "\
asl-guardian — keep this machine's firewall open to what air-service-locator
and the declared services need, whatever the network prefix of the moment.

USAGE
    asl-guardian [options]            Run: follow the network, keep the sets.
    asl-guardian --show [options]     Print what would be opened, touch nothing.
    asl-guardian --create-sets        Create the two ipset sets, empty if new
                                      (what asl-guardian-sets.service runs
                                      before ufw at boot).
    asl-guardian --install-hook       Once, as root: create the sets, add one
                                      rule per family to /etc/ufw/before.rules
                                      and before6.rules, enable
                                      asl-guardian-sets.service, reload ufw.
                                      Undone entirely if ufw refuses.
    asl-guardian --remove             Undo everything: stop and disable both
                                      units, remove the rules, reload ufw,
                                      destroy the sets.

OPTIONS
    --openings <dir>      the declared openings (default: /etc/asl/openings.d)
    --interface <name>    a local-network interface; repeatable (default: the
                          interfaces that carry a default route)
    --grace <seconds>     how long a vanished prefix stays open (default: 3600)
    --interval <seconds>  how often the network is re-read (default: 10; a
                          change seen by `ip monitor` wakes it sooner)
    --version             print the version, then exit
    --help                this

OPENINGS
    One per line in /etc/asl/openings.d/*.conf — files owned by root, not
    writable by group or others:

        # name     protocol  ports      scope
        air-sshd   tcp       2222       local-network
        asl-echo   udp       6631-6639  anywhere

    scope: anywhere | local-network | roots | peer | directory (the last three
    are read and reported as not served yet).
";

/// Ce que la ligne de commande demande.
#[derive(Debug, PartialEq, Eq)]
enum Geste {
    Tourner,
    Montrer,
    CreerLesEnsembles,
    PoserLAccroche,
    ToutRetirer,
    Version,
    Aide,
}

#[derive(Debug, PartialEq, Eq)]
struct Reglages {
    geste: Geste,
    ouvertures: PathBuf,
    interfaces: BTreeSet<String>,
    grace: Duration,
    intervalle: Duration,
}

fn lire(arguments: &[String]) -> Result<Reglages, String> {
    let mut reglages = Reglages {
        geste: Geste::Tourner,
        ouvertures: PathBuf::from("/etc/asl/openings.d"),
        interfaces: BTreeSet::new(),
        grace: Duration::from_secs(3600),
        intervalle: Duration::from_secs(10),
    };
    let mut gestes = Vec::new();
    let mut suite = arguments.iter();
    while let Some(argument) = suite.next() {
        let mut valeur = || {
            suite
                .next()
                .cloned()
                .ok_or_else(|| format!("{argument} attend une valeur"))
        };
        let secondes = |texte: String, min: u64| -> Result<Duration, String> {
            match texte.parse::<u64>() {
                Ok(n) if n >= min => Ok(Duration::from_secs(n)),
                _ => Err(format!(
                    "{argument} : un entier de secondes, au moins {min}, et non « {texte} »"
                )),
            }
        };
        match argument.as_str() {
            "--show" => gestes.push(Geste::Montrer),
            "--create-sets" => gestes.push(Geste::CreerLesEnsembles),
            "--install-hook" => gestes.push(Geste::PoserLAccroche),
            "--remove" => gestes.push(Geste::ToutRetirer),
            "--version" => gestes.push(Geste::Version),
            "--help" | "-h" => gestes.push(Geste::Aide),
            "--openings" => reglages.ouvertures = PathBuf::from(valeur()?),
            "--interface" => {
                reglages.interfaces.insert(valeur()?);
            }
            "--grace" => reglages.grace = secondes(valeur()?, 0)?,
            "--interval" => reglages.intervalle = secondes(valeur()?, 1)?,
            autre => return Err(format!("option inconnue : {autre} (asl-guardian --help)")),
        }
    }
    if gestes.contains(&Geste::Aide) {
        reglages.geste = Geste::Aide;
    } else if gestes.contains(&Geste::Version) {
        reglages.geste = Geste::Version;
    } else if gestes.len() > 1 {
        return Err(
            "un seul geste à la fois : --show, --create-sets, --install-hook ou --remove"
                .to_owned(),
        );
    } else if let Some(geste) = gestes.pop() {
        reglages.geste = geste;
    }
    Ok(reglages)
}

fn main() -> ExitCode {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let reglages = match lire(&arguments) {
        Ok(reglages) => reglages,
        Err(faute) => {
            eprintln!("asl-guardian : {faute}");
            return ExitCode::from(2);
        }
    };
    match reglages.geste {
        Geste::Aide => {
            print!("{AIDE}");
            ExitCode::SUCCESS
        }
        Geste::Version => {
            println!("asl-guardian {}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        _ => executer(&reglages),
    }
}

#[cfg(not(target_os = "linux"))]
fn executer(_reglages: &Reglages) -> ExitCode {
    eprintln!(
        "asl-guardian : ce système n'est pas encore servi — Linux (ufw et ipset) seulement \
         dans cette version ; nftables, firewalld et macOS suivent (guardian.md §9)"
    );
    ExitCode::from(2)
}

#[cfg(target_os = "linux")]
fn executer(reglages: &Reglages) -> ExitCode {
    let exiger_root = || {
        if systeme::root() {
            Ok(())
        } else {
            Err("ce geste se fait en root (sudo asl-guardian …)".to_owned())
        }
    };
    let issue = match reglages.geste {
        Geste::Montrer => {
            montrer(reglages);
            Ok(())
        }
        Geste::CreerLesEnsembles => {
            exiger_root().and_then(|()| systeme::ipset(&ensembles::script_de_creation()))
        }
        Geste::PoserLAccroche => exiger_root()
            .and_then(|()| systeme::poser_l_accroche())
            .map(|dits| dits.iter().for_each(|dit| println!("{dit}"))),
        Geste::ToutRetirer => exiger_root()
            .and_then(|()| systeme::tout_retirer())
            .map(|dits| dits.iter().for_each(|dit| println!("{dit}"))),
        Geste::Tourner => exiger_root().map(|()| tourner(reglages)),
        Geste::Version | Geste::Aide => Ok(()),
    };
    match issue {
        Ok(()) => ExitCode::SUCCESS,
        Err(faute) => {
            eprintln!("asl-guardian : {faute}");
            ExitCode::from(2)
        }
    }
}

/// `--show` : ce que le gardien ouvrirait maintenant, sans rien toucher.
#[cfg(target_os = "linux")]
fn montrer(reglages: &Reglages) {
    let (ouvertures, dits) = systeme::lire_ouvertures(&reglages.ouvertures);
    for dit in &dits {
        println!("ouvertures     {dit}");
    }
    let vu = systeme::lire_vu();
    println!(
        "interfaces     {}",
        vu.interfaces(&reglages.interfaces)
            .into_iter()
            .collect::<Vec<_>>()
            .join(", ")
    );
    for reseau in vu.reseau_local(&reglages.interfaces) {
        println!("réseau local   {reseau}");
    }
    for ouverture in ouvertures
        .iter()
        .filter(|ouverture| !ouverture.portee.servie())
    {
        println!(
            "non servie     {} ({}) : portée {} — pas encore",
            ouverture.nom,
            ouverture.protocole,
            ouverture.portee.nom()
        );
    }
    print!(
        "{}",
        ensembles::script_de_remplacement(&ensembles::entrees(
            &ouvertures,
            &vu.reseau_local(&reglages.interfaces)
        ))
    );
}

/// **LA BOUCLE** : relire, recalculer, remplacer si quelque chose a changé —
/// et de toute façon toutes les trente relectures, pour réparer un ensemble
/// qu'on aurait vidé à la main.
///
/// Le gardien arrêté, les ensembles GARDENT leur dernier contenu : un
/// redémarrage ou une panne du gardien ne ferme rien. Seul `--remove` vide.
#[cfg(target_os = "linux")]
fn tourner(reglages: &Reglages) {
    use std::sync::mpsc;
    use std::time::Instant;

    println!(
        "asl-guardian {} — ouvertures {}",
        env!("CARGO_PKG_VERSION"),
        reglages.ouvertures.display()
    );
    let accroches = systeme::accroches();
    if accroches.is_empty() {
        println!(
            "accroche       aucune posée : les ensembles se tiennent, mais ufw ne les lit pas (asl-guardian --install-hook)"
        );
    } else {
        for fichier in accroches {
            println!("accroche       {fichier}");
        }
    }
    let (reveil, attente) = mpsc::channel();
    systeme::ecouter_le_reseau(reveil);
    let mut memoire = reseau::Memoire::nouvelle(reglages.grace);
    let mut applique: Option<BTreeSet<ensembles::Entree>> = None;
    let mut local_avant: BTreeSet<reseau::Reseau> = BTreeSet::new();
    let mut present_avant: BTreeSet<reseau::Reseau> = BTreeSet::new();
    let mut dits_avant: Vec<String> = Vec::new();
    let mut tours: u32 = 0;
    loop {
        let (ouvertures, dits) = systeme::lire_ouvertures(&reglages.ouvertures);
        if dits != dits_avant {
            for dit in &dits {
                println!("ouvertures     {dit}");
            }
            for ouverture in ouvertures
                .iter()
                .filter(|ouverture| !ouverture.portee.servie())
            {
                println!(
                    "non servie     {} : portée {} — pas encore, rien n'est ouvert pour elle",
                    ouverture.nom,
                    ouverture.portee.nom()
                );
            }
            dits_avant = dits;
        }
        let present = systeme::lire_vu().reseau_local(&reglages.interfaces);
        let local = memoire.retenir(Instant::now(), &present);
        for reseau in local.difference(&local_avant) {
            println!("réseau local   + {reseau}");
        }
        for reseau in local_avant.difference(&local) {
            println!("réseau local   − {reseau} (grâce écoulée)");
        }
        for reseau in present_avant.difference(&present) {
            if local.contains(reseau) {
                println!(
                    "réseau local   ~ {reseau} n'est plus vu : gardé {} s",
                    reglages.grace.as_secs()
                );
            }
        }
        local_avant.clone_from(&local);
        present_avant = present;
        let voulues = ensembles::entrees(&ouvertures, &local);
        let reparer = tours.checked_rem(30) == Some(0);
        if applique.as_ref() != Some(&voulues) || reparer {
            match systeme::ipset(&ensembles::script_de_remplacement(&voulues)) {
                Ok(()) => {
                    if applique.as_ref() != Some(&voulues) {
                        println!("ensembles      {} entrée(s) en service", voulues.len());
                    }
                    applique = Some(voulues);
                }
                Err(faute) => {
                    println!("ensembles      {faute} — on recommence au prochain tour");
                    applique = None;
                }
            }
        }
        tours = tours.wrapping_add(1);
        // Un événement réveille plus tôt ; on laisse passer la seconde qui
        // suit — une adresse en amène souvent plusieurs — avant de relire.
        if attente.recv_timeout(reglages.intervalle).is_ok() {
            std::thread::sleep(Duration::from_secs(1));
            while attente.try_recv().is_ok() {}
        }
    }
}

#[cfg(test)]
mod essais {
    use super::*;

    fn avec(arguments: &[&str]) -> Result<Reglages, String> {
        lire(
            &arguments
                .iter()
                .map(|argument| (*argument).to_owned())
                .collect::<Vec<_>>(),
        )
    }

    #[test]
    fn les_defauts() {
        let lus = avec(&[]).expect("lus");
        assert_eq!(lus.geste, Geste::Tourner);
        assert_eq!(lus.ouvertures, PathBuf::from("/etc/asl/openings.d"));
        assert_eq!(lus.grace, Duration::from_secs(3600));
        assert_eq!(lus.intervalle, Duration::from_secs(10));
    }

    #[test]
    fn les_options() {
        let lus = avec(&[
            "--show",
            "--interface",
            "eth0",
            "--interface",
            "wlan0",
            "--grace",
            "60",
            "--interval",
            "5",
            "--openings",
            "/tmp/o",
        ])
        .expect("lus");
        assert_eq!(lus.geste, Geste::Montrer);
        assert_eq!(lus.interfaces.len(), 2);
        assert_eq!(lus.grace, Duration::from_secs(60));
        assert_eq!(lus.intervalle, Duration::from_secs(5));
        assert_eq!(avec(&["--remove"]).expect("lus").geste, Geste::ToutRetirer);
        assert_eq!(
            avec(&["--install-hook"]).expect("lus").geste,
            Geste::PoserLAccroche
        );
        assert_eq!(
            avec(&["--create-sets"]).expect("lus").geste,
            Geste::CreerLesEnsembles
        );
        assert_eq!(
            avec(&["--remove", "--help"]).expect("lus").geste,
            Geste::Aide
        );
    }

    #[test]
    fn les_refus() {
        assert!(avec(&["--retirer"]).is_err());
        assert!(avec(&["--remove", "--install-hook"]).is_err());
        assert!(avec(&["--interval", "0"]).is_err());
        assert!(avec(&["--grace"]).is_err());
        assert!(avec(&["--grace", "-1"]).is_err());
    }

    #[test]
    fn l_aide_dit_chaque_option() {
        for option in [
            "--show",
            "--create-sets",
            "--install-hook",
            "--remove",
            "--openings",
            "--interface",
            "--grace",
            "--interval",
            "--version",
            "--help",
        ] {
            assert!(AIDE.contains(option), "{option}");
        }
    }
}
