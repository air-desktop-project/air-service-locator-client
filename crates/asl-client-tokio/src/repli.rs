//! Le repli aux racines (décision 113) : ce qu'on fait quand l'annuaire local
//! se tait, et comment on y revient.
//!
//! # LE PROBLÈME QUE ÇA CASSE
//!
//! Une machine dont le domaine est confié à un annuaire local est renvoyée
//! vers lui par chaque racine (`421`). S'il se tait — une box qui change de
//! préfixe, une machine éteinte —, la machine va de l'un à l'autre sans fin,
//! et **n'est annoncée nulle part** : seize jours sans bail, en novembre 2026.
//!
//! # CE QUI LA CASSE, ET QUI DÉCIDE
//!
//! Après un annuaire local muet, l'annonce aux racines se fait en repli —
//! `POST /v1/annonce?fallback=roots` ([`crate::Connexion::annoncer_en_repli`]).
//! **Ce n'est pas le client qui décide** : la racine tient le bail si le
//! propriétaire du domaine l'a permis (`roots_fallback`), et rend le `421`
//! sinon — comme une racine d'avant la 0.52.0, qui ignore la demande. Le
//! client n'a donc rien à savoir du réglage : il demande, et lit la réponse.
//!
//! # ET LE RETOUR
//!
//! Tant que la racine tient le bail, une [`SondeDuRetour`] essaie l'annuaire
//! local toutes les [`RETOUR_MS`], **à côté** : sa propre tâche, sa propre
//! socket, et le bail des racines ne s'interrompt pas pendant qu'on cherche.
//! Dès qu'il répond, celui qui tient le bail le ferme et s'annonce chez lui —
//! le domaine est confié à l'annuaire local, et c'est là que l'annonce doit
//! vivre.
//!
//! **Les deux qui s'en servent sont [`crate::Attache`]** — un daemon tiers —
//! **et `asl echo` / `asl announce`** : la même sonde, la même cadence, pour
//! que les deux se comportent de la même façon.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use crate::Connexion;
use crate::attache::{Annuaire, confiance_de};

/// **Tous les combien, en repli aux racines, on essaie l'annuaire local**, en
/// millisecondes : trente secondes.
///
/// Un essai est une poignée de main QUIC par membre, rien de plus — aucune
/// annonce, aucune authentification. Plus serré, on solliciterait pour rien un
/// annuaire qui a peut-être une raison de se taire ; plus lâche, l'annonce
/// resterait aux racines bien après qu'il est revenu.
pub const RETOUR_MS: u64 = 30_000;

/// **La sonde du retour de l'annuaire local**, qui tourne à côté du bail
/// tenu par les racines.
///
/// Toutes les `cadence`, elle ouvre une connexion à chacun des membres, sous
/// l'identité que le renvoi nomme ([`confiance_de`]) ; dès qu'une s'ouvre,
/// elle la ferme, [`SondeDuRetour::revenu`] passe à vrai, et la tâche
/// s'arrête. **Elle ne fait rien d'autre** : c'est celui qui tient le bail qui
/// lit ce drapeau, ferme la connexion des racines, et s'annonce chez lui.
///
/// # SA DESTRUCTION L'ARRÊTE
///
/// Comme une [`crate::Attache`] : une sonde que plus personne ne lit n'a
/// aucune raison de solliciter un annuaire.
#[derive(Debug)]
pub struct SondeDuRetour {
    tache: tokio::task::JoinHandle<()>,
    revenu: Arc<AtomicBool>,
}

impl SondeDuRetour {
    /// Lance la sonde vers ces membres de l'annuaire local.
    ///
    /// **Dans un runtime tokio**, comme [`crate::Attache::annoncer`] : la
    /// sonde est une tâche de fond. Une liste vide ne revient jamais.
    #[must_use]
    pub fn lancer(
        chez_lui: Vec<Annuaire>,
        cadence: Duration,
        alea: Arc<dyn Fn() -> [u8; 16] + Send + Sync>,
    ) -> Self {
        let revenu = Arc::new(AtomicBool::new(false));
        let drapeau = Arc::clone(&revenu);
        let tache = tokio::spawn(async move {
            loop {
                tokio::time::sleep(cadence).await;
                if repond(&chez_lui, &*alea).await {
                    drapeau.store(true, Ordering::Release);
                    return;
                }
            }
        });
        Self { tache, revenu }
    }

    /// L'annuaire local a-t-il répondu ?
    #[must_use]
    pub fn revenu(&self) -> bool {
        self.revenu.load(Ordering::Acquire)
    }
}

impl Drop for SondeDuRetour {
    fn drop(&mut self) {
        self.tache.abort();
    }
}

/// Un des membres ouvre-t-il une connexion ? Elle est fermée aussitôt.
async fn repond(chez_lui: &[Annuaire], alea: &(dyn Fn() -> [u8; 16] + Sync)) -> bool {
    for membre in chez_lui {
        let confiance = confiance_de(membre);
        if let Ok(mut connexion) =
            Connexion::ouvrir_confiance(membre.adresse, &membre.nom, &confiance, alea).await
        {
            let _ = connexion.fermer().await;
            return true;
        }
    }
    false
}
