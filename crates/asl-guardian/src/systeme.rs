//! **CE QUI TOUCHE AU SYSTÈME** — lire `/proc`, appeler `ipset`, `ufw` et
//! `systemctl`, écrire les deux fichiers d'ufw. Tout ce qui décide est
//! ailleurs, pur ; ici, on exécute et on rapporte.
//!
//! # DES PROGRAMMES NOMMÉS PAR LEUR CHEMIN, ET VÉRIFIÉS AVANT D'ÊTRE LANCÉS
//!
//! Aucun programme n'est cherché dans `PATH` : un `PATH` se règle par qui
//! lance le processus, et un `ipset` posé plus tôt dans la liste ferait ce
//! qu'il veut avec `CAP_NET_ADMIN`. Chaque programme a son chemin absolu
//! ([`IPSET`], [`UFW`], [`SYSTEMCTL`]), et **avant chaque lancement** on
//! vérifie ([`digne_de_confiance`]) que le fichier, une fois les liens
//! résolus, et chacun de ses répertoires parents appartiennent à root et ne
//! sont écrits ni par le groupe ni par les autres (C22).
//!
//! # POURQUOI ENCORE `ipset`, ET PLUS `ip monitor`
//!
//! Le jugement de coût, en clair (décision 112, `guardian.md` §9) :
//!
//! - **`ip -o monitor` est retiré.** Il ne faisait que réveiller le gardien
//!   plus tôt ; relire `/proc` toutes les cinq secondes coûte quelques
//!   microsecondes, et la grâce couvre largement ce délai au changement de
//!   préfixe. Un programme de moins à lancer avec une capacité.
//! - **`ipset` reste**, par son chemin, vérifié. Parler à `ip_set` sans lui
//!   demanderait une socket `AF_NETLINK`, que la bibliothèque standard
//!   n'ouvre pas : `libc` et de l'`unsafe`, que ce dépôt ne permet que dans
//!   `asl-adresses` (C4) — ou une crate tierce (`netlink-sys`) qui en porte —,
//!   PLUS le protocole nfnetlink d'ipset écrit à la main (création, vidage,
//!   ajout, échange, destruction, attributs imbriqués), qu'aucune crate en
//!   Rust pur ne sert. C'est un chantier à part entière, nommé dans
//!   `guardian.md` §13 ; d'ici là, un exécutable système vérifié vaut mieux
//!   qu'un codec écrit à la hâte sous `CAP_NET_ADMIN`.

use std::fs;
use std::io::Write;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use crate::accroche::{self, Famille};
use crate::ouvertures::{self, Ouverture};
use crate::reseau::{self, Vu};

/// `ipset`, d'`ipset` (Debian, Ubuntu : `/usr/sbin`).
pub const IPSET: &str = "/usr/sbin/ipset";
/// `ufw`.
pub const UFW: &str = "/usr/sbin/ufw";
/// `systemctl`.
pub const SYSTEMCTL: &str = "/usr/bin/systemctl";

/// `CAP_NET_ADMIN`, bit 12 des masques de `/proc/self/status`.
const CAP_NET_ADMIN: u32 = 12;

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
/// Le gardien tient `CAP_NET_ADMIN` : un fichier d'ouvertures qu'un
/// utilisateur pourrait modifier serait un moyen, pour lui, d'ouvrir le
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

/// **CE PROGRAMME PEUT-IL ÊTRE LANCÉ ?** Un chemin absolu ; le fichier, liens
/// résolus, ordinaire et exécutable ; lui et chacun de ses répertoires
/// appartenant à root, et écrits par root seul. Sinon, on ne le lance pas.
///
/// # Errors
///
/// Ce qui ne va pas, pour le journal.
pub fn digne_de_confiance(chemin: &str) -> Result<PathBuf, String> {
    let donne = Path::new(chemin);
    if !donne.is_absolute() {
        return Err(format!("{chemin} : un chemin absolu est exigé"));
    }
    let reel = fs::canonicalize(donne).map_err(|faute| format!("{chemin} : {faute}"))?;
    let meta = fs::metadata(&reel).map_err(|faute| format!("{} : {faute}", reel.display()))?;
    if !meta.is_file() || meta.permissions().mode() & 0o111 == 0 {
        return Err(format!(
            "{} n'est pas un fichier exécutable",
            reel.display()
        ));
    }
    for etape in reel.ancestors() {
        let meta = fs::metadata(etape).map_err(|faute| format!("{} : {faute}", etape.display()))?;
        if let Some(raison) = mal_garde(&meta) {
            return Err(format!(
                "{} refusé : {} — {raison}",
                chemin,
                etape.display()
            ));
        }
    }
    Ok(reel)
}

fn commande(chemin: &str) -> Result<Command, String> {
    let reel = digne_de_confiance(chemin)?;
    let mut commande = Command::new(reel);
    // Un environnement vide, sauf la langue : rien de ce qu'a reçu le
    // gardien ne passe au programme qu'il lance.
    commande.env_clear().env("LC_ALL", "C").stdin(Stdio::null());
    Ok(commande)
}

/// **PASSE UN SCRIPT À `ipset restore`**, en un appel.
///
/// # Errors
///
/// Ce qu'`ipset` a dit, s'il a refusé ou n'a pas pu être lancé.
pub fn ipset(script: &str) -> Result<(), String> {
    let mut enfant = commande(IPSET)?
        .arg("restore")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|faute| format!("{IPSET} ne se lance pas ({faute})"))?;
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

/// Une ligne de `/proc/self/status`.
fn statut(champ: &str) -> Option<String> {
    fs::read_to_string("/proc/self/status")
        .ok()?
        .lines()
        .find_map(|ligne| {
            ligne
                .strip_prefix(champ)
                .and_then(|reste| reste.strip_prefix(':'))
                .map(|reste| reste.trim().to_owned())
        })
}

/// Ce processus est-il root (uid effectif) ? Lu dans `/proc/self/status` :
/// sans `libc`, c'est la façon de le savoir.
#[must_use]
pub fn root() -> bool {
    statut("Uid").and_then(|uids| uids.split_whitespace().nth(1).map(str::to_owned))
        == Some("0".to_owned())
}

/// Ce processus a-t-il `CAP_NET_ADMIN` effective ? C'est tout ce qu'il faut
/// au gardien, et à `--create-sets` (C21).
#[must_use]
pub fn net_admin() -> bool {
    statut("CapEff")
        .and_then(|masque| u64::from_str_radix(&masque, 16).ok())
        .is_some_and(|masque| masque & (1_u64 << CAP_NET_ADMIN) != 0)
}

/// Lance une commande, et rend `Ok` si elle a réussi, sa sortie d'erreur
/// sinon.
fn lancer(programme: &str, arguments: &[&str]) -> Result<(), String> {
    let sortie = commande(programme)?
        .args(arguments)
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
    commande(UFW)
        .and_then(|mut commande| {
            commande
                .arg("status")
                .output()
                .map_err(|faute| faute.to_string())
        })
        .is_ok_and(|sortie| {
            String::from_utf8_lossy(&sortie.stdout)
                .lines()
                .any(|ligne| ligne.trim() == "Status: active")
        })
}

fn recharger_ufw() -> Result<(), String> {
    if ufw_actif() {
        lancer(UFW, &["reload"])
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

/// **POSE L'ACCROCHE** — une fois, à la main, en root : la seule exception
/// à « non root » du gardien (C21), parce qu'elle écrit deux fichiers d'ufw
/// qui appartiennent à root (`0640`), active une unité et recharge ufw. Rien
/// de cela ne se fait plus ensuite : le service, lui, ne touche qu'aux
/// ensembles, sous un utilisateur dynamique.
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
    if let Err(faute) = lancer(SYSTEMCTL, &["enable", "asl-guardian-sets.service"]) {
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
/// C'est ce que fait `--remove`, et `--remove-hook` quand dpkg retire le
/// paquet (le `prerm`, qui n'est qu'un `exec` vers ce binaire — C22).
///
/// # Errors
///
/// La première étape qui a échoué ; les précédentes restent faites.
pub fn tout_retirer() -> Result<Vec<String>, String> {
    let mut dits = Vec::new();
    match lancer(
        SYSTEMCTL,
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
            dits.push("ensembles      déjà absents".to_owned());
        }
        Err(faute) => return Err(faute),
    }
    Ok(dits)
}

/// Ce qu'on sait des accroches, pour le dire au démarrage. Sous un
/// utilisateur dynamique, les fichiers d'ufw (`0640 root`) ne se lisent pas :
/// on le dit, sans en conclure qu'elles manquent.
#[must_use]
pub fn accroches() -> Vec<String> {
    [Famille::V6, Famille::V4]
        .into_iter()
        .map(|famille| match fs::read_to_string(famille.fichier()) {
            Ok(texte) if accroche::posee(&texte, famille) => {
                format!("{} : posée", famille.fichier())
            }
            Ok(_) => format!(
                "{} : ABSENTE (asl-guardian --install-hook, en root)",
                famille.fichier()
            ),
            Err(_) => format!(
                "{} : illisible d'ici (normal sans root) — `asl-guardian --show` en root le dit",
                famille.fichier()
            ),
        })
        .collect()
}

#[cfg(test)]
mod essais {
    use super::*;

    #[test]
    fn un_chemin_relatif_n_est_jamais_lance() {
        assert!(digne_de_confiance("ipset").is_err());
        assert!(digne_de_confiance("./ipset").is_err());
    }

    #[test]
    fn un_programme_du_systeme_passe() {
        // `/usr/bin/env` : root, 0755, dans des répertoires de root — sur
        // toute machine où ces essais tournent.
        assert!(digne_de_confiance("/usr/bin/env").is_ok());
    }

    #[test]
    fn un_programme_d_un_utilisateur_est_refuse() {
        let dossier =
            std::env::temp_dir().join(format!("asl-guardian-essai-{}", std::process::id()));
        let _ = fs::create_dir_all(&dossier);
        let faux = dossier.join("ipset");
        fs::write(&faux, "#!/bin/sh\n").expect("écrit");
        fs::set_permissions(&faux, fs::Permissions::from_mode(0o755)).expect("mode");
        let refus = digne_de_confiance(faux.to_str().expect("utf-8"));
        let _ = fs::remove_dir_all(&dossier);
        if root() {
            // En root, le fichier est à root : c'est le répertoire temporaire
            // (inscriptible par tous) qui doit le faire refuser.
            assert!(refus.is_err());
        } else {
            assert!(refus.expect_err("refusé").contains("et non à root"));
        }
    }
}
