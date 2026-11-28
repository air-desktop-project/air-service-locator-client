//! **CE QUE « LE RÉSEAU LOCAL » CONTIENT EN CE MOMENT** — et ce qu'il contenait
//! il y a peu (`guardian.md` §3, décision 113).
//!
//! # POURQUOI LE GARDIEN EXISTE
//!
//! Le 2026-11-12, la box de la maison a changé de préfixe IPv6
//! (`2a01:cb19:d27:2f00::/64` → `2a01:cb19:aa5:9600::/64`). Les règles ufw
//! écrites pour l'ancien préfixe ont fermé l'annuaire local et les échos de
//! quatre machines, et rien ne l'a dit pendant seize jours. **Ce module est la
//! réponse** : le réseau local n'est jamais écrit, il est LU — dans les
//! adresses que portent les interfaces, à chaque tour — et ce qui disparaît
//! reste ouvert le temps d'une grâce, pour que les connexions de l'ancien
//! préfixe finissent leur vie.
//!
//! # CE QUI EST LU, ET D'OÙ
//!
//! Tout ce qui décide est pur et éprouvé sur des tables figées ; seule
//! `systeme.rs` lit `/proc` :
//!
//! - les adresses IPv6 et leurs drapeaux (`asl-adresses`, `/proc/net/if_inet6`) ;
//! - les routes par défaut IPv6 (`/proc/net/ipv6_route`) et IPv4
//!   (`/proc/net/route`), qui désignent **les interfaces du réseau local** :
//!   celles par où l'on sort ;
//! - les routes IPv4 sur le lien (`/proc/net/route`, passerelle nulle), qui
//!   donnent les sous-réseaux IPv4.
//!
//! # UN PRÉFIXE EST UN /64
//!
//! Une adresse globale ou ULA donne son /64 : c'est la taille de tout lien
//! IPv6 où SLAAC fonctionne (RFC 4291 §2.5.1), et c'est celle qu'une box
//! délègue au réseau de la maison. Lire la longueur que `/proc` annonce ne
//! changerait rien en pratique et coûterait un champ de plus à `asl-adresses`,
//! que l'écho emploie aussi.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::time::{Duration, Instant};

use asl_adresses::Adresse;

/// Un réseau : une adresse et la longueur de son préfixe.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Reseau {
    /// Un préfixe IPv6.
    V6(Ipv6Addr, u8),
    /// Un préfixe IPv4.
    V4(Ipv4Addr, u8),
}

impl fmt::Display for Reseau {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::V6(adresse, longueur) => write!(f, "{adresse}/{longueur}"),
            Self::V4(adresse, longueur) => write!(f, "{adresse}/{longueur}"),
        }
    }
}

impl Reseau {
    /// Le préfixe de longueur `longueur` qui contient `adresse`.
    #[must_use]
    pub fn v6(adresse: Ipv6Addr, longueur: u8) -> Self {
        let masque = u128::MAX
            .checked_shl(128_u32.saturating_sub(u32::from(longueur)))
            .unwrap_or(0);
        Self::V6(Ipv6Addr::from(u128::from(adresse) & masque), longueur)
    }

    /// Le préfixe de longueur `longueur` qui contient `adresse`.
    #[must_use]
    pub fn v4(adresse: Ipv4Addr, longueur: u8) -> Self {
        let masque = u32::MAX
            .checked_shl(32_u32.saturating_sub(u32::from(longueur)))
            .unwrap_or(0);
        Self::V4(Ipv4Addr::from(u32::from(adresse) & masque), longueur)
    }

    /// IPv6 ?
    #[must_use]
    pub const fn est_v6(&self) -> bool {
        matches!(self, Self::V6(..))
    }
}

/// **« TOUTE SOURCE »**, en réseaux qu'`ipset` accepte : un `hash:net` refuse
/// la longueur nulle, et deux moitiés couvrent tout.
#[must_use]
pub fn partout() -> BTreeSet<Reseau> {
    [
        Reseau::V6(Ipv6Addr::UNSPECIFIED, 1),
        Reseau::V6(Ipv6Addr::from(1_u128 << 127), 1),
        Reseau::V4(Ipv4Addr::UNSPECIFIED, 1),
        Reseau::V4(Ipv4Addr::new(128, 0, 0, 0), 1),
    ]
    .into_iter()
    .collect()
}

/// Une route IPv4 telle que `/proc/net/route` la dit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Route4 {
    /// L'interface.
    pub interface: String,
    /// Le réseau de destination.
    pub destination: Reseau,
    /// La passerelle est-elle nulle — la destination est-elle sur le lien ?
    pub sur_le_lien: bool,
}

/// **LIT `/proc/net/route`** — pur. Les champs sont en hexadécimal, dans
/// l'ordre des octets de la machine : `0001A8C0` est `192.168.1.0` sur un
/// petit-boutiste. On le lit donc par `to_le_bytes` — `/proc/net/route`
/// n'existe que sous Linux, et Linux de nos cibles (x86_64, aarch64) est
/// petit-boutiste.
#[must_use]
pub fn lire_routes4(texte: &str) -> Vec<Route4> {
    texte
        .lines()
        .skip(1)
        .filter_map(|ligne| {
            let champs: Vec<&str> = ligne.split_whitespace().collect();
            let interface = *champs.first()?;
            let destination = u32::from_str_radix(champs.get(1)?, 16).ok()?;
            let passerelle = u32::from_str_radix(champs.get(2)?, 16).ok()?;
            let drapeaux = u32::from_str_radix(champs.get(3)?, 16).ok()?;
            let masque = u32::from_str_radix(champs.get(7)?, 16).ok()?;
            // RTF_UP : une route qui n'est pas montée ne dit rien du lien.
            if drapeaux & 0x1 == 0 {
                return None;
            }
            let masque = Ipv4Addr::from(masque.to_le_bytes());
            let longueur = u8::try_from(u32::from(masque).count_ones()).ok()?;
            Some(Route4 {
                interface: interface.to_owned(),
                destination: Reseau::v4(Ipv4Addr::from(destination.to_le_bytes()), longueur),
                sur_le_lien: passerelle == 0,
            })
        })
        .collect()
}

/// **LIT `/proc/net/ipv6_route`** — pur — et rend les interfaces qui portent
/// une route par défaut IPv6 montée. `lo` en porte souvent une, « injoignable »
/// : elle est écartée.
#[must_use]
pub fn defauts6(texte: &str) -> BTreeSet<String> {
    texte
        .lines()
        .filter_map(|ligne| {
            let champs: Vec<&str> = ligne.split_whitespace().collect();
            let destination = *champs.first()?;
            let longueur = *champs.get(1)?;
            let drapeaux = u32::from_str_radix(champs.get(8)?, 16).ok()?;
            let interface = *champs.get(9)?;
            let defaut = destination.bytes().all(|octet| octet == b'0') && longueur == "00";
            (defaut && drapeaux & 0x1 != 0 && interface != "lo").then(|| interface.to_owned())
        })
        .collect()
}

/// Ce que le système dit à un instant : de quoi calculer le réseau local.
#[derive(Debug, Clone, Default)]
pub struct Vu {
    /// Les adresses IPv6 et leurs drapeaux.
    pub adresses: Vec<Adresse>,
    /// Les routes IPv4.
    pub routes4: Vec<Route4>,
    /// Les interfaces qui portent une route par défaut IPv6.
    pub defauts6: BTreeSet<String>,
}

impl Vu {
    /// **LES INTERFACES DU RÉSEAU LOCAL** : celles que l'exploitant a nommées
    /// (`--interface`), sinon celles par où l'on sort — une route par défaut,
    /// en IPv6 ou en IPv4. Un tunnel (WireGuard, une VPN) n'en porte pas, et
    /// son préfixe n'est donc pas « le réseau local » ; c'est ce qu'on veut.
    #[must_use]
    pub fn interfaces(&self, nommees: &BTreeSet<String>) -> BTreeSet<String> {
        if !nommees.is_empty() {
            return nommees.clone();
        }
        let mut sortie = self.defauts6.clone();
        for route in &self.routes4 {
            if route.destination == Reseau::V4(Ipv4Addr::UNSPECIFIED, 0) {
                sortie.insert(route.interface.clone());
            }
        }
        sortie
    }

    /// **LE RÉSEAU LOCAL, ICI ET MAINTENANT** — sans la grâce, que
    /// [`Memoire`] ajoute.
    ///
    /// - les /64 des adresses IPv6 globales et ULA des interfaces retenues,
    ///   dépréciées comprises (une adresse dépréciée sert encore, et ses
    ///   voisins aussi) mais pas celles que le réseau a dites douteuses ;
    /// - `fe80::/10`, toujours : le lien local ne dépend d'aucun préfixe ;
    /// - les sous-réseaux IPv4 sur le lien de ces interfaces, sauf
    ///   `169.254.0.0/16`, qui n'est pas un réseau mais une absence de DHCP.
    #[must_use]
    pub fn reseau_local(&self, nommees: &BTreeSet<String>) -> BTreeSet<Reseau> {
        let interfaces = self.interfaces(nommees);
        let mut reseaux: BTreeSet<Reseau> = BTreeSet::new();
        reseaux.insert(Reseau::v6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0), 10));
        for adresse in &self.adresses {
            if !interfaces.contains(&adresse.interface) || adresse.etat.douteuse {
                continue;
            }
            let ula = (adresse.adresse.segments()[0] & 0xfe00) == 0xfc00;
            if ula || asl_adresses::globale(adresse.adresse) {
                reseaux.insert(Reseau::v6(adresse.adresse, 64));
            }
        }
        for route in &self.routes4 {
            if route.sur_le_lien
                && interfaces.contains(&route.interface)
                && route.destination != Reseau::V4(Ipv4Addr::UNSPECIFIED, 0)
                && route.destination != Reseau::v4(Ipv4Addr::new(169, 254, 0, 0), 16)
            {
                reseaux.insert(route.destination);
            }
        }
        reseaux
    }
}

/// **LA GRÂCE** : un réseau qui disparaît reste dans la portée pendant
/// `grace`, compté depuis la dernière fois qu'on l'a vu.
///
/// Un changement de préfixe ne se fait pas d'un coup : les adresses de
/// l'ancien sont dépréciées, puis expirent quand leur durée de validité
/// s'épuise, et un voisin peut encore en parler entre-temps. La grâce laisse
/// ces conversations finir ; elle ne rouvre jamais un réseau qu'on n'a pas vu.
#[derive(Debug)]
pub struct Memoire {
    vus: BTreeMap<Reseau, Instant>,
    grace: Duration,
}

impl Memoire {
    /// Une mémoire vide, avec cette grâce.
    #[must_use]
    pub const fn nouvelle(grace: Duration) -> Self {
        Self {
            vus: BTreeMap::new(),
            grace,
        }
    }

    /// Note ce qui est vu `maintenant`, oublie ce qui a passé sa grâce, et
    /// rend ce qui reste.
    pub fn retenir(
        &mut self,
        maintenant: Instant,
        presents: &BTreeSet<Reseau>,
    ) -> BTreeSet<Reseau> {
        for reseau in presents {
            self.vus.insert(*reseau, maintenant);
        }
        let grace = self.grace;
        self.vus.retain(|_, vu| {
            maintenant
                .checked_duration_since(*vu)
                .is_none_or(|ecart| ecart <= grace)
        });
        self.vus.keys().copied().collect()
    }
}

#[cfg(test)]
mod essais {
    use super::*;
    use asl_adresses::lire_la_table;

    /// La maison du 2026-11-28 : `enp3s0f0` sur le nouveau préfixe, une
    /// temporaire dépréciée de l'ancien, l'ULA de la box, le lien local, et un
    /// tunnel WireGuard qui porte un préfixe à lui.
    const ADRESSES: &str = "\
2a01cb190aa596003ac986fffe479d54 02 40 00 00 enp3s0f0
2a01cb190d272f00aaaabbbbccccdddd 02 40 00 21 enp3s0f0
fd3fcb218a9700010000000000000102 02 40 00 80 enp3s0f0
fe800000000000003ac986fffe479d54 02 40 20 80 enp3s0f0
20010db8000000990000000000000001 05 40 00 80 wg0
00000000000000000000000000000001 01 80 10 80 lo
";

    const ROUTES6: &str = "\
00000000000000000000000000000000 00 00000000000000000000000000000000 00 fe800000000000000000000000000001 00000400 00000001 00000000 00000003 enp3s0f0
00000000000000000000000000000000 00 00000000000000000000000000000000 00 00000000000000000000000000000000 ffffffff 00000001 00000000 00200200 lo
20010db8000000990000000000000000 40 00000000000000000000000000000000 00 00000000000000000000000000000000 00000100 00000001 00000000 00000001 wg0
";

    const ROUTES4: &str = "\
Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT
enp3s0f0\t00000000\t0101A8C0\t0003\t0\t0\t100\t00000000\t0\t0\t0
enp3s0f0\t0001A8C0\t00000000\t0001\t0\t0\t100\t00FFFFFF\t0\t0\t0
enp3s0f0\t0000FEA9\t00000000\t0001\t0\t0\t1000\t0000FFFF\t0\t0\t0
wg0\t000A000A\t00000000\t0001\t0\t0\t0\t00FFFFFF\t0\t0\t0
";

    fn vu() -> Vu {
        Vu {
            adresses: lire_la_table(ADRESSES),
            routes4: lire_routes4(ROUTES4),
            defauts6: defauts6(ROUTES6),
        }
    }

    fn reseau(texte: &str) -> Reseau {
        let (adresse, longueur) = texte.split_once('/').expect("a/l");
        let longueur: u8 = longueur.parse().expect("longueur");
        adresse
            .parse::<Ipv6Addr>()
            .map(|six| Reseau::v6(six, longueur))
            .or_else(|_| {
                adresse
                    .parse::<Ipv4Addr>()
                    .map(|quatre| Reseau::v4(quatre, longueur))
            })
            .expect("adresse")
    }

    #[test]
    fn les_interfaces_sont_celles_par_ou_l_on_sort() {
        let vu = vu();
        assert_eq!(vu.defauts6, BTreeSet::from(["enp3s0f0".to_owned()]));
        assert_eq!(
            vu.interfaces(&BTreeSet::new()),
            BTreeSet::from(["enp3s0f0".to_owned()])
        );
        let nommees = BTreeSet::from(["wg0".to_owned()]);
        assert_eq!(vu.interfaces(&nommees), nommees);
    }

    #[test]
    fn le_reseau_local_de_la_maison() {
        let lu = vu().reseau_local(&BTreeSet::new());
        let attendu: BTreeSet<Reseau> = [
            "2a01:cb19:aa5:9600::/64",
            // L'ancien préfixe, porté par une temporaire dépréciée : encore là.
            "2a01:cb19:d27:2f00::/64",
            "fd3f:cb21:8a97:1::/64",
            "fe80::/10",
            "192.168.1.0/24",
        ]
        .into_iter()
        .map(reseau)
        .collect();
        assert_eq!(lu, attendu);
    }

    #[test]
    fn une_adresse_douteuse_ne_compte_pas() {
        // 0x80 permanente + 0x08 DADFAILED.
        let mut vu = vu();
        vu.adresses = lire_la_table("20010db8000000770000000000000001 02 40 00 88 enp3s0f0\n");
        assert!(
            !vu.reseau_local(&BTreeSet::new())
                .contains(&reseau("2001:db8:0:77::/64"))
        );
    }

    #[test]
    fn la_grace_garde_puis_oublie() {
        let debut = Instant::now();
        let mut memoire = Memoire::nouvelle(Duration::from_secs(60));
        let ancien = BTreeSet::from([reseau("2a01:cb19:d27:2f00::/64")]);
        let neuf = BTreeSet::from([reseau("2a01:cb19:aa5:9600::/64")]);
        assert_eq!(memoire.retenir(debut, &ancien), ancien);
        let apres = |secondes| {
            debut
                .checked_add(Duration::from_secs(secondes))
                .expect("instant")
        };
        // Le préfixe change : les deux, pendant la grâce.
        let pendant = memoire.retenir(apres(30), &neuf);
        assert!(pendant.is_superset(&ancien) && pendant.is_superset(&neuf));
        // Grâce épuisée : le neuf seul.
        assert_eq!(memoire.retenir(apres(91), &neuf), neuf);
    }

    #[test]
    fn partout_couvre_tout_sans_longueur_nulle() {
        let tout = partout();
        assert_eq!(tout.len(), 4);
        assert!(
            tout.iter()
                .all(|reseau| !matches!(reseau, Reseau::V6(_, 0) | Reseau::V4(_, 0)))
        );
        assert_eq!(reseau("8000::/1").to_string(), "8000::/1");
    }

    #[test]
    fn les_masques() {
        assert_eq!(
            Reseau::v6(
                "2a01:cb19:aa5:9600:dea6:32ff:fe55:730".parse().expect("v6"),
                64
            )
            .to_string(),
            "2a01:cb19:aa5:9600::/64"
        );
        assert_eq!(
            Reseau::v4(Ipv4Addr::new(192, 168, 1, 77), 24).to_string(),
            "192.168.1.0/24"
        );
        assert_eq!(
            Reseau::v4(Ipv4Addr::new(10, 1, 2, 3), 0).to_string(),
            "0.0.0.0/0"
        );
    }
}
