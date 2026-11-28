//! **Renvoyé vers un annuaire local qui se tait** (serveur, `annuaires.md`
//! §2 ter, « Quand le préfixe de la box change » ; décision 111).
//!
//! Une racine renvoie (`421`) toute annonce d'une machine dont le domaine est
//! hébergé par un annuaire local, tant qu'un membre de cet annuaire tient sa
//! voie vers elle. Que ce membre soit injoignable d'ici — un pare-feu resté
//! sur l'ancien préfixe de la box, constaté le 2026-11-28 — ne l'empêche pas :
//! l'écho revenait aux racines (« un seul saut »), qui le renvoyaient au même
//! endroit, sans fin et sans un mot. Seize jours sans bail, et l'application
//! disait seulement « parti ».
//!
//! Il la rend **visible** et **moins serrée** — et, quand le domaine le
//! permet (`roots_fallback`, décision 113), il la **casse** : l'annonce aux
//! racines demande alors le repli, la racine tient le bail, et
//! [`guetter_le_retour`] dit quand l'annuaire local répond de nouveau.
//!
//! - chaque tour manqué compte ; au [`SEUIL`], une ligne `ALERTE :` dit depuis
//!   combien de tours et de minutes, et quoi vérifier ; puis une par
//!   [`RAPPEL`], et rien entre deux ;
//! - entre deux tours, on **recule** : une seconde, doublée à chaque tour,
//!   plafonnée à [`RECUL_MAX`] ;
//! - le premier bail tenu remet le compte à zéro, et dit « rétabli » s'il y
//!   avait eu une ALERTE.
//!
//! **Pur** : l'instant est passé par l'appelant, et les essais le
//! choisissent.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use asl_client_tokio::Reglages;

/// Combien de tours manqués de suite font une ALERTE.
///
/// **Cinq** : chaque tour attend déjà l'annuaire local le temps d'une
/// personne, puis recule ; cinq tours, c'est une à deux minutes — plus qu'un
/// redémarrage de l'annuaire, bien moins que seize jours.
pub(crate) const SEUIL: u32 = 5;

/// Tous les combien redire l'ALERTE tant qu'elle dure : dix minutes, comme le
/// serveur pour la voie entre membres (décision 111).
pub(crate) const RAPPEL: Duration = Duration::from_secs(10 * 60);

/// Le recul le plus long entre deux tours.
pub(crate) const RECUL_MAX: Duration = Duration::from_secs(60);

/// **Tous les combien, en repli aux racines, on sonde l'annuaire local**
/// (décision 113) : trente secondes — un aller-retour QUIC sur une socket à
/// part, sans toucher au bail des racines.
pub(crate) const RETOUR: Duration = Duration::from_secs(30);

/// **Guette le retour de l'annuaire local** (décision 113) : toutes les
/// [`RETOUR`], une connexion à lui, avec la patience d'`asl announce`, sur
/// une socket à part ; dès qu'une s'ouvre, elle est fermée, `revenu` passe à
/// vrai, et la tâche s'arrête. C'est celui qui tient le bail des racines qui
/// le lit, et qui s'en va.
pub(crate) async fn guetter_le_retour(chez_lui: Reglages, revenu: Arc<AtomicBool>) {
    loop {
        tokio::time::sleep(RETOUR).await;
        if let Ok(mut connexion) = crate::commandes::ouvrir(&chez_lui).await {
            let _ = connexion.fermer().await;
            revenu.store(true, Ordering::Release);
            return;
        }
    }
}

/// Le compte des renvois vers un annuaire local muet.
#[derive(Debug, Default)]
pub(crate) struct RenvoisMuets {
    /// Les tours manqués de suite.
    tours: u32,
    /// L'instant du premier.
    depuis: Option<Instant>,
    /// L'instant de la dernière ALERTE dite.
    dite: Option<Instant>,
}

impl RenvoisMuets {
    /// Un tour de plus où l'annuaire local s'est tu : la ligne à écrire, et
    /// combien attendre avant le tour suivant.
    pub(crate) fn muet(&mut self, maintenant: Instant) -> (String, Duration) {
        let depuis = *self.depuis.get_or_insert(maintenant);
        self.tours = self.tours.saturating_add(1);
        let recul = Duration::from_secs(1)
            .checked_mul(
                1_u32
                    .checked_shl(self.tours.saturating_sub(1))
                    .unwrap_or(u32::MAX),
            )
            .unwrap_or(RECUL_MAX)
            .min(RECUL_MAX);
        let a_dire = self.tours >= SEUIL
            && self
                .dite
                .is_none_or(|dite| maintenant.saturating_duration_since(dite) >= RAPPEL);
        let ligne = if a_dire {
            self.dite = Some(maintenant);
            format!(
                "ALERTE : aucun bail depuis {} tours ({} min) — les racines renvoient vers \
                 l'annuaire local, qui ne répond pas d'ici. Vérifiez que l'annuaire local \
                 tourne et que son pare-feu laisse passer l'UDP 6630 depuis ce réseau \
                 (décision 111). On recommence dans {} s.",
                self.tours,
                maintenant.saturating_duration_since(depuis).as_secs() / 60,
                recul.as_secs()
            )
        } else if self.tours >= SEUIL {
            String::new()
        } else {
            format!(
                "l'annuaire local ne répond pas — retour aux racines dans {} s (tour {}).",
                recul.as_secs(),
                self.tours
            )
        };
        (ligne, recul)
    }

    /// Un bail est tenu : le compte retombe. Rend la ligne « rétabli » s'il y
    /// avait eu une ALERTE.
    pub(crate) fn tenu(&mut self) -> Option<String> {
        let ligne = self.dite.map(|_| {
            format!(
                "bail RÉTABLI après {} tour(s) renvoyé(s) vers un annuaire local muet.",
                self.tours
            )
        });
        *self = Self::default();
        ligne
    }
}

#[cfg(test)]
mod essais {
    use super::{RAPPEL, RECUL_MAX, RenvoisMuets, SEUIL};
    use std::time::{Duration, Instant};

    #[test]
    fn les_tours_reculent_alertent_au_seuil_puis_au_rappel_et_se_retablissent() {
        let debut = Instant::now();
        let mut compte = RenvoisMuets::default();
        let mut reculs = Vec::new();
        for tour in 1..SEUIL {
            let (ligne, recul) = compte.muet(debut);
            assert!(ligne.contains(&format!("tour {tour}")), "{ligne}");
            reculs.push(recul.as_secs());
        }
        assert_eq!(reculs, [1, 2, 4, 8]);
        // Au seuil : l'ALERTE.
        let (ligne, recul) = compte.muet(debut);
        assert!(ligne.starts_with("ALERTE"), "{ligne}");
        assert_eq!(recul, Duration::from_secs(16));
        // Puis rien, jusqu'au rappel ; le recul plafonne.
        let (ligne, recul) = compte.muet(debut.checked_add(Duration::from_secs(60)).unwrap());
        assert!(ligne.is_empty(), "{ligne}");
        assert_eq!(recul, Duration::from_secs(32));
        for _ in 0..40 {
            let (_, recul) = compte.muet(debut);
            assert!(recul <= RECUL_MAX);
        }
        let plus_tard = debut.checked_add(RAPPEL).unwrap();
        let (ligne, recul) = compte.muet(plus_tard);
        assert!(
            ligne.starts_with("ALERTE") && ligne.contains("(10 min)"),
            "{ligne}"
        );
        assert_eq!(recul, RECUL_MAX);
        // Un bail : « rétabli », puis le repos.
        assert!(compte.tenu().is_some_and(|ligne| ligne.contains("RÉTABLI")));
        assert_eq!(compte.tenu(), None);
        let (ligne, recul) = compte.muet(debut);
        assert!(ligne.contains("tour 1"), "{ligne}");
        assert_eq!(recul, Duration::from_secs(1));
    }
}
