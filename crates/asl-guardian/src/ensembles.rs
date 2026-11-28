//! **CE QUE LE GARDIEN ÉCRIT : DEUX ENSEMBLES `ipset`, ET RIEN D'AUTRE**
//! (`guardian.md` §5, décision 113).
//!
//! # POURQUOI DES ENSEMBLES, ET PAS DES RÈGLES
//!
//! Les règles du pare-feu appartiennent à l'exploitant. Le gardien n'en
//! réécrit aucune : il pose **une fois** une règle d'accroche par famille
//! (`accroche.rs`) qui accepte ce qu'un ensemble contient, puis ne touche plus
//! qu'au CONTENU de l'ensemble. Un changement de préfixe, c'est trois lignes
//! d'`ipset` ; la configuration d'ufw ne bouge pas.
//!
//! Les ensembles sont de type `hash:net,port` : une entrée est un réseau
//! source ET un protocole-port de destination (`2a01:…::/64,tcp:2222`), et
//! l'accroche les compare par `src,dst`. Ouvrir 2222 au réseau local n'ouvre
//! donc ni 2222 au reste du monde, ni le reste des ports au réseau local.
//!
//! # LE REMPLACEMENT EST ATOMIQUE
//!
//! On remplit un ensemble de travail, puis `swap` l'échange avec l'ensemble
//! en service : à aucun instant le pare-feu ne voit un ensemble à moitié
//! rempli, ni vide. Le tout passe par `ipset restore`, en un appel.

use std::collections::BTreeSet;

use crate::ouvertures::{Ouverture, Portee, Protocole};
use crate::reseau::{self, Reseau};

/// L'ensemble IPv6 en service.
pub const ENSEMBLE6: &str = "asl-guardian-6";
/// L'ensemble IPv4 en service.
pub const ENSEMBLE4: &str = "asl-guardian-4";

/// **Ce qu'on met dans les ensembles** : un réseau, un protocole, une plage.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Entree {
    /// La source.
    pub reseau: Reseau,
    /// Le protocole.
    pub protocole: Protocole,
    /// Les ports, comme `ipset` les écrit.
    pub ports: String,
}

impl Entree {
    fn ligne(&self, ensemble: &str) -> String {
        format!(
            "add {ensemble} {},{}:{}",
            self.reseau, self.protocole, self.ports
        )
    }
}

/// **LES ENTRÉES** : chaque ouverture servie, multipliée par les réseaux de sa
/// portée. Une portée non servie ne donne rien — elle n'ouvre pas à tort.
#[must_use]
pub fn entrees(ouvertures: &[Ouverture], local: &BTreeSet<Reseau>) -> BTreeSet<Entree> {
    let partout = reseau::partout();
    let mut sortie = BTreeSet::new();
    for ouverture in ouvertures {
        let reseaux = match ouverture.portee {
            Portee::Anywhere => &partout,
            Portee::LocalNetwork => local,
            Portee::Roots | Portee::Peer | Portee::Directory => continue,
        };
        for reseau in reseaux {
            sortie.insert(Entree {
                reseau: *reseau,
                protocole: ouverture.protocole,
                ports: ouverture.ports(),
            });
        }
    }
    sortie
}

fn creer(ensemble: &str, famille: &str) -> String {
    format!("create {ensemble} hash:net,port family {famille} -exist")
}

/// **CRÉER LES DEUX ENSEMBLES, VIDES S'ILS N'EXISTENT PAS** — ce que
/// `asl-guardian --create-sets` passe à `ipset restore` au démarrage, AVANT
/// ufw : une accroche qui nomme un ensemble absent fait échouer le
/// chargement de tout le pare-feu.
#[must_use]
pub fn script_de_creation() -> String {
    format!(
        "{}\n{}\n",
        creer(ENSEMBLE6, "inet6"),
        creer(ENSEMBLE4, "inet")
    )
}

/// **LE SCRIPT DE REMPLACEMENT** pour `ipset restore` : créer si besoin,
/// remplir les ensembles de travail, les échanger, les détruire.
#[must_use]
pub fn script_de_remplacement(entrees: &BTreeSet<Entree>) -> String {
    let mut lignes = Vec::new();
    for (ensemble, famille, v6) in [(ENSEMBLE6, "inet6", true), (ENSEMBLE4, "inet", false)] {
        let travail = format!("{ensemble}-next");
        lignes.push(creer(ensemble, famille));
        lignes.push(creer(&travail, famille));
        lignes.push(format!("flush {travail}"));
        for entree in entrees.iter().filter(|entree| entree.reseau.est_v6() == v6) {
            lignes.push(entree.ligne(&travail));
        }
        lignes.push(format!("swap {travail} {ensemble}"));
        lignes.push(format!("destroy {travail}"));
    }
    let mut script = lignes.join("\n");
    script.push('\n');
    script
}

/// **CE QUI DÉFAIT TOUT** : les deux ensembles détruits. À ne passer qu'après
/// le retrait des accroches et le rechargement d'ufw — un ensemble référencé
/// ne se détruit pas.
#[must_use]
pub fn script_de_destruction() -> String {
    format!("destroy {ENSEMBLE6}\ndestroy {ENSEMBLE4}\n")
}

#[cfg(test)]
mod essais {
    use super::*;
    use crate::ouvertures::lire;
    use std::net::{Ipv4Addr, Ipv6Addr};

    fn local() -> BTreeSet<Reseau> {
        BTreeSet::from([
            Reseau::v6("2a01:cb19:aa5:9600::".parse::<Ipv6Addr>().expect("v6"), 64),
            Reseau::v4(Ipv4Addr::new(192, 168, 1, 0), 24),
        ])
    }

    #[test]
    fn local_network_suit_le_reseau_et_anywhere_couvre_tout() {
        let (ouvertures, _) =
            lire("ssh tcp 2222 local-network\necho udp 6631-6639 anywhere\nr udp 6630 roots\n");
        let lues = entrees(&ouvertures, &local());
        // 2 réseaux locaux × ssh + 4 moitiés × echo ; roots ne donne rien.
        assert_eq!(lues.len(), 6);
        assert!(lues.iter().all(|entree| entree.ports != "6630"));
        let script = script_de_remplacement(&lues);
        assert!(script.contains("add asl-guardian-6-next 2a01:cb19:aa5:9600::/64,tcp:2222\n"));
        assert!(script.contains("add asl-guardian-4-next 192.168.1.0/24,tcp:2222\n"));
        assert!(script.contains("add asl-guardian-6-next 8000::/1,udp:6631-6639\n"));
        assert!(script.contains("add asl-guardian-4-next 0.0.0.0/1,udp:6631-6639\n"));
        // Aucune entrée IPv4 dans l'ensemble IPv6, ni l'inverse.
        assert!(!script.contains("asl-guardian-6-next 192."));
        assert!(!script.contains("asl-guardian-4-next 2a01"));
    }

    #[test]
    fn le_remplacement_se_fait_par_echange() {
        let script = script_de_remplacement(&BTreeSet::new());
        let lignes: Vec<&str> = script.lines().collect();
        assert_eq!(
            lignes,
            [
                "create asl-guardian-6 hash:net,port family inet6 -exist",
                "create asl-guardian-6-next hash:net,port family inet6 -exist",
                "flush asl-guardian-6-next",
                "swap asl-guardian-6-next asl-guardian-6",
                "destroy asl-guardian-6-next",
                "create asl-guardian-4 hash:net,port family inet -exist",
                "create asl-guardian-4-next hash:net,port family inet -exist",
                "flush asl-guardian-4-next",
                "swap asl-guardian-4-next asl-guardian-4",
                "destroy asl-guardian-4-next",
            ]
        );
        assert_eq!(script_de_creation().lines().count(), 2);
        assert_eq!(
            script_de_destruction(),
            "destroy asl-guardian-6\ndestroy asl-guardian-4\n"
        );
    }
}
