//! **LES OUVERTURES DÉCLARÉES** — ce qu'un service demande au pare-feu, dit en
//! portée et jamais en adresse (`guardian.md` §2, décision 113).
//!
//! # LA FORME D'UN FICHIER
//!
//! Un fichier `/etc/asl/openings.d/<nom>.conf` porte une ouverture par ligne,
//! quatre champs séparés par des blancs ; `#` commence un commentaire :
//!
//! ```text
//! # nom        protocole  ports       portée
//! air-sshd     tcp        2222        local-network
//! asl-echo     udp        6631-6639   anywhere
//! ```
//!
//! **Il n'y a pas d'adresse à écrire, et c'est tout l'objet** : une adresse
//! écrite dans un fichier est une adresse qui sera fausse au prochain
//! changement de préfixe de la box. La portée, elle, le gardien la recalcule.
//!
//! # CE QUI EST SERVI EN B, ET CE QUI NE L'EST PAS ENCORE
//!
//! Les cinq portées de la spécification se lisent toutes ; `anywhere` et
//! `local-network` sont servies. `roots`, `peer` et `directory` demandent de
//! connaître les racines et l'annuaire du moment : elles viennent avec les
//! déclarations des composants d'asl, et d'ici là une ligne qui les nomme
//! est lue, gardée, et **dite non servie** — jamais ouverte à tort, jamais
//! refusée comme une faute.

use std::fmt;

/// Le protocole d'une ouverture.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Protocole {
    /// TCP.
    Tcp,
    /// UDP.
    Udp,
}

impl fmt::Display for Protocole {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Tcp => "tcp",
            Self::Udp => "udp",
        })
    }
}

/// D'où l'on peut joindre ce qui est ouvert — recalculé en continu.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Portee {
    /// Toute source, IPv4 et IPv6.
    Anywhere,
    /// Le réseau local du moment : préfixes globaux et ULA des interfaces
    /// retenues, le lien local, les sous-réseaux IPv4 sur le lien.
    LocalNetwork,
    /// Les racines (pas encore servie).
    Roots,
    /// L'autre membre de l'annuaire local (pas encore servie).
    Peer,
    /// L'annuaire qui tient le bail (pas encore servie).
    Directory,
}

impl Portee {
    /// Le nom qu'on écrit dans un fichier.
    #[must_use]
    pub const fn nom(self) -> &'static str {
        match self {
            Self::Anywhere => "anywhere",
            Self::LocalNetwork => "local-network",
            Self::Roots => "roots",
            Self::Peer => "peer",
            Self::Directory => "directory",
        }
    }

    /// Le gardien sait-il, aujourd'hui, ce que cette portée contient ?
    #[must_use]
    pub const fn servie(self) -> bool {
        matches!(self, Self::Anywhere | Self::LocalNetwork)
    }

    fn lire(texte: &str) -> Option<Self> {
        [
            Self::Anywhere,
            Self::LocalNetwork,
            Self::Roots,
            Self::Peer,
            Self::Directory,
        ]
        .into_iter()
        .find(|portee| portee.nom() == texte)
    }
}

/// **Une plage de ports bornée.** Mille vingt-quatre ports au plus : `ipset`
/// déplie une plage en autant d'entrées, et une ligne qui ouvrirait
/// `1-65535` à un préfixe n'est pas une ouverture, c'est un trou.
pub const PLAGE_MAX: u16 = 1024;

/// Une ouverture : qui, quoi, depuis où.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Ouverture {
    /// Le nom donné par le fichier — il sert au journal, pas au pare-feu.
    pub nom: String,
    /// Le protocole.
    pub protocole: Protocole,
    /// Le premier port.
    pub premier: u16,
    /// Le dernier port (égal au premier pour un port seul).
    pub dernier: u16,
    /// D'où.
    pub portee: Portee,
}

impl Ouverture {
    /// Les ports comme `ipset` les écrit : `2222`, ou `6631-6639`.
    #[must_use]
    pub fn ports(&self) -> String {
        if self.premier == self.dernier {
            self.premier.to_string()
        } else {
            format!("{}-{}", self.premier, self.dernier)
        }
    }
}

/// Une ligne qu'on n'a pas pu lire, avec sa place.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Faute {
    /// Le numéro de la ligne, à partir de 1.
    pub ligne: usize,
    /// Ce qui ne va pas, en français.
    pub raison: String,
}

/// **LIT UN FICHIER D'OUVERTURES** — pur. Une ligne fautive n'empêche pas de
/// lire les autres : elle est rendue dans les fautes, et l'appelant la dit.
#[must_use]
pub fn lire(texte: &str) -> (Vec<Ouverture>, Vec<Faute>) {
    let mut ouvertures = Vec::new();
    let mut fautes = Vec::new();
    for (indice, brute) in texte.lines().enumerate() {
        let ligne = indice.saturating_add(1);
        let utile = brute.split('#').next().unwrap_or("").trim();
        if utile.is_empty() {
            continue;
        }
        match ligne_d_ouverture(utile) {
            Ok(ouverture) => ouvertures.push(ouverture),
            Err(raison) => fautes.push(Faute { ligne, raison }),
        }
    }
    (ouvertures, fautes)
}

fn ligne_d_ouverture(texte: &str) -> Result<Ouverture, String> {
    let champs: Vec<&str> = texte.split_whitespace().collect();
    let [nom, protocole, ports, portee] = champs.as_slice() else {
        return Err(format!(
            "quatre champs attendus (nom, protocole, ports, portée), {} lus",
            champs.len()
        ));
    };
    if nom.is_empty()
        || nom.len() > 64
        || !nom
            .bytes()
            .all(|octet| octet.is_ascii_alphanumeric() || matches!(octet, b'-' | b'_' | b'.'))
    {
        return Err(format!(
            "nom invalide « {nom} » : 1 à 64 caractères parmi a-z, 0-9, « - », « _ », « . »"
        ));
    }
    let protocole = match *protocole {
        "tcp" => Protocole::Tcp,
        "udp" => Protocole::Udp,
        autre => return Err(format!("protocole « {autre} » : tcp ou udp")),
    };
    let (premier, dernier) = plage(ports)?;
    let portee = Portee::lire(portee).ok_or_else(|| {
        format!("portée « {portee} » : anywhere, local-network, roots, peer ou directory")
    })?;
    Ok(Ouverture {
        nom: (*nom).to_owned(),
        protocole,
        premier,
        dernier,
        portee,
    })
}

fn plage(texte: &str) -> Result<(u16, u16), String> {
    let port = |morceau: &str| -> Result<u16, String> {
        match morceau.parse::<u16>() {
            Ok(0) | Err(_) => Err(format!("port « {morceau} » : un entier de 1 à 65535")),
            Ok(port) => Ok(port),
        }
    };
    let (premier, dernier) = match texte.split_once('-') {
        Some((debut, fin)) => (port(debut)?, port(fin)?),
        None => {
            let seul = port(texte)?;
            (seul, seul)
        }
    };
    if dernier < premier {
        return Err(format!("plage « {texte} » à l'envers"));
    }
    if dernier.saturating_sub(premier) >= PLAGE_MAX {
        return Err(format!("plage « {texte} » : {PLAGE_MAX} ports au plus"));
    }
    Ok((premier, dernier))
}

#[cfg(test)]
mod essais {
    use super::*;

    #[test]
    fn une_ligne_par_ouverture_et_les_commentaires_sautes() {
        let (lues, fautes) = lire(
            "# en-tête\n\nair-sshd tcp 2222 local-network # le SSH de la maison\nasl-echo udp 6631-6639 anywhere\n",
        );
        assert!(fautes.is_empty(), "{fautes:?}");
        assert_eq!(lues.len(), 2);
        assert_eq!(lues[0].nom, "air-sshd");
        assert_eq!(lues[0].protocole, Protocole::Tcp);
        assert_eq!(lues[0].ports(), "2222");
        assert_eq!(lues[0].portee, Portee::LocalNetwork);
        assert_eq!(lues[1].ports(), "6631-6639");
        assert_eq!(lues[1].portee, Portee::Anywhere);
    }

    #[test]
    fn une_faute_dit_sa_ligne_et_n_empeche_pas_les_autres() {
        let (lues, fautes) =
            lire("a tcp 22 local-network\nb icmp 1 anywhere\nc udp 53 local-network\n");
        assert_eq!(lues.len(), 2);
        assert_eq!(fautes.len(), 1);
        assert_eq!(fautes[0].ligne, 2);
        assert!(fautes[0].raison.contains("tcp ou udp"));
    }

    #[test]
    fn les_refus() {
        for mauvaise in [
            "a tcp 0 anywhere",
            "a tcp 70000 anywhere",
            "a tcp 30-20 anywhere",
            "a tcp 1-2000 anywhere",
            "a tcp 22 everywhere",
            "a tcp 22",
            "a/b tcp 22 anywhere",
            "a tcp 22 anywhere en-trop",
        ] {
            let (lues, fautes) = lire(mauvaise);
            assert!(lues.is_empty(), "« {mauvaise} » acceptée");
            assert_eq!(fautes.len(), 1, "« {mauvaise} »");
        }
    }

    #[test]
    fn les_portees_non_servies_se_lisent_et_se_disent() {
        let (lues, fautes) = lire("r udp 6630 roots\np udp 6630 peer\nd udp 6631 directory\n");
        assert!(fautes.is_empty());
        assert!(lues.iter().all(|ouverture| !ouverture.portee.servie()));
        assert!(Portee::Anywhere.servie() && Portee::LocalNetwork.servie());
    }

    #[test]
    fn la_plage_maximale_passe_tout_juste() {
        let (lues, fautes) = lire("a udp 1000-2023 anywhere\n");
        assert!(fautes.is_empty(), "{fautes:?}");
        assert_eq!(lues[0].dernier, 2023);
    }
}
