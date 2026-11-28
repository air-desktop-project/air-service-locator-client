//! **CE QUI TOUCHE AU SYSTÈME** — lire `/proc`, appeler `ipset`, `ip`, `ufw`
//! et `systemctl`, écrire les deux fichiers d'ufw. Tout ce qui décide est
//! ailleurs, pur ; ici, on exécute et on rapporte.
//!
//! # DES PROGRAMMES, PAS DES SOCKETS
//!
//! Parler netlink à `ip_set` ou à `rtnetlink` demanderait une socket
//! `AF_NETLINK`, que la bibliothèque standard n'ouvre pas : il faudrait
//! `libc` et de l'`unsafe`, que ce dépôt ne permet que dans `asl-adresses`
//! (C4). `ipset restore` et `ip -o monitor` font ce travail, sont là où
//! `ipset` est installé (le paquet en dépend) et où `iproute2` l'est (toute
//! Ubuntu), et se relisent dans le journal. Un événement d'`ip monitor` ne
//! fait que RÉVEILLER le gardien plus tôt : ce qu'il croit vient toujours de
//! `/proc`, relu en entier.

use std::collections::BTreeSet;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::mpsc::Sender;

use crate::accroche::{self, Famille};
use crate::ouvertures::{self, Ouverture};
use crate::reseau::{self, Vu};

/// Ce que le système dit du réseau, maintenant. Ce qui ne se lit pas est
/// vide : le gardien n'ouvre alors au réseau local que le lien local.
#[must_use]
pub fn lire_vu() -> Vu {
    let lu = |chemin: &str| fs::read_to_string(chemin).unwrap_or_default();
    Vu {
        adresses: asl_adresses::adresses(),
        routes4: reseau::lire_routes4(&lu("/proc/net/route")),
        defauts6: reseau::defauts6(&lu("/proc/net/ipv6_route")),
    }
}

/// **LES OUVERTURES DU RÉPERTOIRE**, et ce qu'il faut en dire au journal.
///
/// # UN FICHIER QU'UN AUTRE QUE ROOT PEUT ÉCRIRE EST IGNORÉ
///
/// Le gardien tourne en root avec `CAP_NET_ADMIN` : un fichier d'ouvertures
/// qu'un utilisateur pourrait modifier serait un moyen, pour lui, d'ouvrir le
/// pare-feu. Le répertoire et chaque fichier doivent appartenir à root et
/// n'être écrits ni par le groupe ni par les autres ; sinon, le fichier est
/// sauté, et le journal dit pourquoi. Seuls les `*.conf` sont lus — une copie
/// de sauvegarde (`.conf~`, `.dpkg-old`) ne s'applique pas par surprise.
#[must_use]
pub fn lire_ouvertures(repertoire: &Path) -> (Vec<Ouverture>, Vec<String>) {
    let mut ouvertures = Vec::new();
    let mut dits = Vec::new();
    match fs::metadata(repertoire) {
        Err(_) => return (ouvertures, dits),
        Ok(meta) => {
            if let Some(raison) = mal_garde(&meta) {
                dits.push(format!("{} ignoré : {raison}", repertoire.display()));
                return (ouvertures, dits);
            }
        }
    }
    let mut fichiers: Vec<PathBuf> = fs::read_dir(repertoire)
        .map(|entrees| {
            entrees
                .filter_map(Result::ok)
                .map(|entree| entree.path())
                .filter(|chemin| {
                    chemin
                        .extension()
                        .is_some_and(|extension| extension == "conf")
                })
                .collect()
        })
        .unwrap_or_default();
    fichiers.sort();
    for fichier in fichiers {
        let meta = match fs::symlink_metadata(&fichier) {
            Ok(meta) if meta.is_file() => meta,
            Ok(_) => {
                dits.push(format!(
                    "{} ignoré : ce n'est pas un fichier ordinaire",
                    fichier.display()
                ));
                continue;
            }
            Err(faute) => {
                dits.push(format!("{} ignoré : {faute}", fichier.display()));
                continue;
            }
        };
        if let Some(raison) = mal_garde(&meta) {
            dits.push(format!("{} ignoré : {raison}", fichier.display()));
            continue;
        }
        let texte = match fs::read_to_string(&fichier) {
            Ok(texte) => texte,
            Err(faute) => {
                dits.push(format!("{} ignoré : {faute}", fichier.display()));
                continue;
            }
        };
        let (lues, fautes) = ouvertures::lire(&texte);
        for faute in fautes {
            dits.push(format!(
                "{}:{} : {}",
                fichier.display(),
                faute.ligne,
                faute.raison
            ));
        }
        ouvertures.extend(lues);
    }
    (ouvertures, dits)
}

fn mal_garde(meta: &fs::Metadata) -> Option<String> {
    if meta.uid() != 0 {
        return Some(format!(
            "il appartient à l'uid {}, et non à root",
            meta.uid()
        ));
    }
    if meta.permissions().mode() & 0o022 != 0 {
        return Some(format!(
            "le groupe ou les autres peuvent l'écrire (mode {:o})",
            meta.permissions().mode() & 0o7777
        ));
    }
    None
}

/// **PASSE UN SCRIPT À `ipset restore`**, en un appel.
///
/// # Errors
///
/// Ce qu'`ipset` a dit, s'il a refusé ou n'a pas pu être lancé.
pub fn ipset(script: &str) -> Result<(), String> {
    let mut enfant = Command::new("ipset")
        .arg("restore")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|faute| {
            format!("ipset ne se lance pas ({faute}) — le paquet `ipset` est-il installé ?")
        })?;
    if let Some(mut entree) = enfant.stdin.take() {
        entree
            .write_all(script.as_bytes())
            .map_err(|faute| format!("ipset : {faute}"))?;
    }
    let sortie = enfant
        .wait_with_output()
        .map_err(|faute| format!("ipset : {faute}"))?;
    if sortie.status.success() {
        Ok(())
    } else {
        Err(format!(
            "ipset restore refuse : {}",
            String::from_utf8_lossy(&sortie.stderr).trim()
        ))
    }
}

/// **ÉCOUTE `ip -o monitor address route`** dans un fil à part, et réveille
/// le gardien à chaque ligne. Sans `ip`, rien n'est envoyé : le gardien
/// relit alors à son rythme, et le dit une fois.
pub fn ecouter_le_reseau(reveil: Sender<()>) {
    let enfant = Command::new("ip")
        .args(["-o", "monitor", "address", "route"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn();
    let Ok(mut enfant) = enfant else {
        println!(
            "réseau         `ip -o monitor` ne se lance pas : relecture à intervalle fixe seulement"
        );
        return;
    };
    let Some(sortie) = enfant.stdout.take() else {
        return;
    };
    std::thread::spawn(move || {
        for ligne in BufReader::new(sortie).lines() {
            if ligne.is_err() || reveil.send(()).is_err() {
                break;
            }
        }
        println!(
            "réseau         `ip -o monitor` s'est arrêté : relecture à intervalle fixe seulement"
        );
        let _ = enfant.wait();
    });
}

/// Ce processus est-il root ? Lu dans `/proc/self/status` (`Uid:` réel,
/// effectif…) : sans `libc`, c'est la façon de le savoir.
#[must_use]
pub fn root() -> bool {
    fs::read_to_string("/proc/self/status").is_ok_and(|statut| {
        statut
            .lines()
            .find_map(|ligne| ligne.strip_prefix("Uid:"))
            .and_then(|uids| uids.split_whitespace().nth(1))
            == Some("0")
    })
}

/// Lance une commande, et rend `Ok` si elle a réussi, sa sortie d'erreur
/// sinon.
fn lancer(programme: &str, arguments: &[&str]) -> Result<(), String> {
    let sortie = Command::new(programme)
        .args(arguments)
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .output()
        .map_err(|faute| format!("{programme} ne se lance pas : {faute}"))?;
    if sortie.status.success() {
        Ok(())
    } else {
        let mut dit = String::from_utf8_lossy(&sortie.stderr).trim().to_owned();
        if dit.is_empty() {
            dit = String::from_utf8_lossy(&sortie.stdout).trim().to_owned();
        }
        Err(format!("{programme} {} : {dit}", arguments.join(" ")))
    }
}

/// ufw est-il actif ? `ufw status` parle la langue du système : on le force
/// en anglais (`LC_ALL=C`) pour lire « Status: active ».
#[must_use]
pub fn ufw_actif() -> bool {
    Command::new("ufw")
        .arg("status")
        .env("LC_ALL", "C")
        .output()
        .is_ok_and(|sortie| {
            String::from_utf8_lossy(&sortie.stdout)
                .lines()
                .any(|ligne| ligne.trim() == "Status: active")
        })
}

fn recharger_ufw() -> Result<(), String> {
    if ufw_actif() {
        lancer("ufw", &["reload"])
    } else {
        Ok(())
    }
}

/// Écrit `texte` dans `chemin` d'un coup — un fichier voisin puis un
/// renommage —, avec le mode de l'original.
fn ecrire(chemin: &Path, texte: &str) -> Result<(), String> {
    let mode = fs::metadata(chemin)
        .map(|meta| meta.permissions().mode() & 0o7777)
        .unwrap_or(0o640);
    let voisin = chemin.with_extension("rules.asl-guardian-tmp");
    fs::write(&voisin, texte).map_err(|faute| format!("{} : {faute}", voisin.display()))?;
    fs::set_permissions(&voisin, fs::Permissions::from_mode(mode))
        .map_err(|faute| format!("{} : {faute}", voisin.display()))?;
    fs::rename(&voisin, chemin).map_err(|faute| format!("{} : {faute}", chemin.display()))
}

/// **POSE L'ACCROCHE** — une fois, à la main, en root :
///
/// 1. les deux ensembles existent (vides s'ils sont neufs) ;
/// 2. `before.rules` et `before6.rules` reçoivent leur bloc, avec une copie
///    `<fichier>.asl-guardian-before` faite la première fois ;
/// 3. `asl-guardian-sets.service` est activée — elle recrée les ensembles
///    avant ufw à chaque démarrage, sans quoi ufw ne chargerait plus rien ;
/// 4. ufw est rechargé. **S'il refuse, tout est remis comme avant**, fichiers
///    et rechargement compris.
///
/// # Errors
///
/// Ce qui a échoué, après remise en l'état.
pub fn poser_l_accroche() -> Result<Vec<String>, String> {
    let mut dits = Vec::new();
    ipset(&crate::ensembles::script_de_creation())?;
    dits.push("ensembles      asl-guardian-6 et asl-guardian-4 présents".to_owned());
    let mut avant: Vec<(PathBuf, String)> = Vec::new();
    for famille in [Famille::V6, Famille::V4] {
        let chemin = PathBuf::from(famille.fichier());
        let texte = fs::read_to_string(&chemin)
            .map_err(|faute| format!("{} : {faute}", chemin.display()))?;
        let neuf = accroche::poser(&texte, famille)
            .map_err(|faute| format!("{} : {faute:?}", chemin.display()))?;
        if neuf == texte {
            dits.push(format!("accroche       {} : déjà posée", chemin.display()));
            continue;
        }
        let copie = PathBuf::from(format!("{}.asl-guardian-before", chemin.display()));
        if !copie.exists() {
            fs::copy(&chemin, &copie).map_err(|faute| format!("{} : {faute}", copie.display()))?;
        }
        avant.push((chemin.clone(), texte));
        ecrire(&chemin, &neuf)?;
        dits.push(format!(
            "accroche       {} : posée (copie : {})",
            chemin.display(),
            copie.display()
        ));
    }
    let defaire = |avant: &[(PathBuf, String)]| {
        for (chemin, texte) in avant {
            let _ = ecrire(chemin, texte);
        }
        let _ = recharger_ufw();
    };
    if let Err(faute) = lancer("systemctl", &["enable", "asl-guardian-sets.service"]) {
        defaire(&avant);
        return Err(format!("{faute} — accroche retirée"));
    }
    dits.push("démarrage      asl-guardian-sets.service activée (avant ufw)".to_owned());
    if let Err(faute) = recharger_ufw() {
        defaire(&avant);
        return Err(format!(
            "{faute} — accroche retirée, ufw rechargé tel qu'avant"
        ));
    }
    dits.push(if ufw_actif() {
        "ufw            rechargé".to_owned()
    } else {
        "ufw            inactif : rien à recharger".to_owned()
    });
    Ok(dits)
}

/// **DÉFAIT TOUT** : les deux services arrêtés et désactivés, les blocs
/// retirés, ufw rechargé, les ensembles détruits. Rien d'autre n'est touché.
///
/// # Errors
///
/// La première étape qui a échoué ; les précédentes restent faites.
pub fn tout_retirer() -> Result<Vec<String>, String> {
    let mut dits = Vec::new();
    match lancer(
        "systemctl",
        &[
            "disable",
            "--now",
            "asl-guardian.service",
            "asl-guardian-sets.service",
        ],
    ) {
        Ok(()) => dits.push(
            "services       asl-guardian et asl-guardian-sets arrêtés et désactivés".to_owned(),
        ),
        Err(faute) => dits.push(format!("services       {faute} (on continue)")),
    }
    for famille in [Famille::V6, Famille::V4] {
        let chemin = PathBuf::from(famille.fichier());
        let Ok(texte) = fs::read_to_string(&chemin) else {
            continue;
        };
        let neuf = accroche::retirer(&texte).map_err(|faute| {
            format!(
                "{} : {faute:?} — retirez le bloc à la main",
                chemin.display()
            )
        })?;
        if neuf != texte {
            ecrire(&chemin, &neuf)?;
            dits.push(format!("accroche       {} : retirée", chemin.display()));
        }
    }
    recharger_ufw()?;
    match ipset(&crate::ensembles::script_de_destruction()) {
        Ok(()) => dits.push("ensembles      détruits".to_owned()),
        Err(faute) if faute.contains("does not exist") => {
            dits.push("ensembles      déjà absents".to_owned())
        }
        Err(faute) => return Err(faute),
    }
    Ok(dits)
}

/// Les accroches posées, par fichier — pour le dire au démarrage.
#[must_use]
pub fn accroches() -> BTreeSet<&'static str> {
    [Famille::V6, Famille::V4]
        .into_iter()
        .filter(|famille| {
            fs::read_to_string(famille.fichier())
                .is_ok_and(|texte| accroche::posee(&texte, *famille))
        })
        .map(Famille::fichier)
        .collect()
}
