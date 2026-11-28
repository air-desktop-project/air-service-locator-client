//! **L'ACCROCHE : UNE RÈGLE PAR FAMILLE, POSÉE UNE FOIS DANS ufw**
//! (`guardian.md` §5.1, décision 113).
//!
//! # POURQUOI DANS ufw, ET PAS DANS UNE TABLE À NOUS
//!
//! Sous nftables, un paquet traverse TOUTES les chaînes de base accrochées à
//! `input`, et un `drop` dans l'une l'emporte sur un `accept` dans l'autre :
//! une table `inet asl` qui accepterait 2222 n'empêcherait pas la politique
//! `deny` d'ufw de le jeter. L'acceptation doit donc vivre DANS la chaîne
//! d'ufw. ufw relit `before.rules` et `before6.rules` à chaque chargement :
//! c'est là qu'on pose la règle, entre deux marques, à la fin de la chaîne
//! `ufw…-before-input` — après la boucle locale, l'état des connexions et
//! l'ICMP qu'ufw règle lui-même, avant les règles de l'exploitant et la
//! politique par défaut.
//!
//! # CE QUE CE MODULE FAIT, ET NE FAIT PAS
//!
//! Il transforme un texte en un autre — pur, idempotent, éprouvé. Il ne lit
//! ni n'écrit aucun fichier (`systeme.rs` s'en charge), et il ne touche à
//! aucune ligne hors de ses marques.

/// La marque d'ouverture du bloc.
pub const DEBUT: &str = "# BEGIN asl-guardian — posé par `asl-guardian --install-hook`, retiré par `asl-guardian --remove`";
/// La marque de fermeture du bloc.
pub const FIN: &str = "# END asl-guardian";

/// Une famille, et ce qui la nomme dans ufw.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Famille {
    /// `before.rules`, chaîne `ufw-before-input`.
    V4,
    /// `before6.rules`, chaîne `ufw6-before-input`.
    V6,
}

impl Famille {
    /// Le fichier d'ufw.
    #[must_use]
    pub const fn fichier(self) -> &'static str {
        match self {
            Self::V4 => "/etc/ufw/before.rules",
            Self::V6 => "/etc/ufw/before6.rules",
        }
    }

    /// La règle d'accroche.
    #[must_use]
    pub fn regle(self) -> String {
        let (chaine, ensemble) = match self {
            Self::V4 => ("ufw-before-input", crate::ensembles::ENSEMBLE4),
            Self::V6 => ("ufw6-before-input", crate::ensembles::ENSEMBLE6),
        };
        format!("-A {chaine} -m set --match-set {ensemble} src,dst -j ACCEPT")
    }
}

/// Ce qui empêche de poser l'accroche.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Faute {
    /// Pas de table `*filter` terminée par `COMMIT` : ce n'est pas un fichier
    /// d'ufw tel qu'on le connaît, et l'on n'y écrit pas.
    PasDeFiltre,
    /// Une marque sans l'autre : quelqu'un a touché au bloc à la main.
    BlocDechire,
}

/// Le texte sans le bloc, s'il y en a un.
///
/// # Errors
///
/// [`Faute::BlocDechire`] si une marque est là sans l'autre.
pub fn retirer(texte: &str) -> Result<String, Faute> {
    let lignes: Vec<&str> = texte.lines().collect();
    let debut = lignes.iter().position(|ligne| *ligne == DEBUT);
    let fin = lignes.iter().position(|ligne| *ligne == FIN);
    let gardees: Vec<&str> = match (debut, fin) {
        (None, None) => return Ok(texte.to_owned()),
        (Some(debut), Some(fin)) if debut < fin => lignes
            .iter()
            .enumerate()
            .filter(|(indice, _)| *indice < debut || *indice > fin)
            .map(|(_, ligne)| *ligne)
            .collect(),
        _ => return Err(Faute::BlocDechire),
    };
    let mut sortie = gardees.join("\n");
    if texte.ends_with('\n') {
        sortie.push('\n');
    }
    Ok(sortie)
}

/// **LE TEXTE AVEC LE BLOC**, posé juste avant le `COMMIT` qui ferme
/// `*filter`. Idempotent : un bloc déjà là est remplacé, jamais doublé.
///
/// # Errors
///
/// [`Faute::PasDeFiltre`] si le fichier n'a pas de `*filter` fermé ;
/// [`Faute::BlocDechire`] si un ancien bloc est déchiré.
pub fn poser(texte: &str, famille: Famille) -> Result<String, Faute> {
    let propre = retirer(texte)?;
    let lignes: Vec<&str> = propre.lines().collect();
    let filtre = lignes
        .iter()
        .position(|ligne| ligne.trim() == "*filter")
        .ok_or(Faute::PasDeFiltre)?;
    let commit = lignes
        .iter()
        .enumerate()
        .skip(filtre)
        .find(|(_, ligne)| ligne.trim() == "COMMIT")
        .map(|(indice, _)| indice)
        .ok_or(Faute::PasDeFiltre)?;
    let regle = famille.regle();
    let mut sortie: Vec<&str> = Vec::with_capacity(lignes.len().saturating_add(3));
    sortie.extend(lignes.iter().take(commit).copied());
    sortie.push(DEBUT);
    sortie.push(&regle);
    sortie.push(FIN);
    sortie.extend(lignes.iter().skip(commit).copied());
    let mut texte = sortie.join("\n");
    texte.push('\n');
    Ok(texte)
}

/// Le bloc est-il posé, et à jour ?
#[must_use]
pub fn posee(texte: &str, famille: Famille) -> bool {
    poser(texte, famille)
        .is_ok_and(|attendu| attendu == texte || attendu.trim_end() == texte.trim_end())
}

#[cfg(test)]
mod essais {
    use super::*;

    /// La fin d'un `before6.rules` d'Ubuntu, réduite.
    const UFW6: &str = "\
# rules.input-after
*filter
:ufw6-before-input - [0:0]
# End required lines
-A ufw6-before-input -i lo -j ACCEPT
-A ufw6-before-input -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
# don't delete the 'COMMIT' line or these rules won't be processed
COMMIT
";

    #[test]
    fn le_bloc_se_pose_avant_commit_et_une_seule_fois() {
        let une = poser(UFW6, Famille::V6).expect("posée");
        let lignes: Vec<&str> = une.lines().collect();
        let commit = lignes
            .iter()
            .position(|ligne| *ligne == "COMMIT")
            .expect("COMMIT");
        assert_eq!(lignes[commit.saturating_sub(3)], DEBUT);
        assert_eq!(
            lignes[commit.saturating_sub(2)],
            "-A ufw6-before-input -m set --match-set asl-guardian-6 src,dst -j ACCEPT"
        );
        assert_eq!(lignes[commit.saturating_sub(1)], FIN);
        // Idempotente.
        assert_eq!(poser(&une, Famille::V6).expect("reposée"), une);
        assert!(posee(&une, Famille::V6));
        assert!(!posee(UFW6, Famille::V6));
    }

    #[test]
    fn retirer_rend_le_texte_d_origine() {
        let posee = poser(UFW6, Famille::V6).expect("posée");
        assert_eq!(retirer(&posee).expect("retirée"), UFW6);
        assert_eq!(retirer(UFW6).expect("rien à retirer"), UFW6);
    }

    #[test]
    fn la_famille_v4_nomme_sa_chaine_et_son_ensemble() {
        let texte = UFW6.replace("ufw6-", "ufw-");
        let posee = poser(&texte, Famille::V4).expect("posée");
        assert!(
            posee.contains(
                "-A ufw-before-input -m set --match-set asl-guardian-4 src,dst -j ACCEPT\n"
            )
        );
    }

    #[test]
    fn les_refus() {
        assert_eq!(poser("# rien\n", Famille::V6), Err(Faute::PasDeFiltre));
        assert_eq!(
            poser("*filter\n-A x\n", Famille::V6),
            Err(Faute::PasDeFiltre)
        );
        let dechire = format!("*filter\n{DEBUT}\nCOMMIT\n");
        assert_eq!(poser(&dechire, Famille::V6), Err(Faute::BlocDechire));
        let inverse = format!("*filter\n{FIN}\n{DEBUT}\nCOMMIT\n");
        assert_eq!(retirer(&inverse), Err(Faute::BlocDechire));
    }
}
