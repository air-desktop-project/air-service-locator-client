//! Le repli aux racines d'une [`Attache`] (décision 113), sur de vraies
//! sockets.
//!
//! # CE QUE CES ESSAIS PROUVENT
//!
//! Qu'un daemon tiers se comporte comme `asl echo` : renvoyé vers un annuaire
//! local qui se tait, il demande le repli à la racine ; si elle l'accepte, il
//! tient le bail chez elle, sonde l'annuaire local à côté, et y revient dès
//! qu'il répond ; si elle refuse (`421`), rien ne change de ce qu'il faisait
//! avant. Et qu'un annuaire local qui RÉPOND, même pour refuser, n'est pas
//! muet : le repli n'est pas pour lui.
//!
//! **Le banc est celui des autres essais** : une vraie poignée de main, une
//! sémantique feinte. Que la racine ait raison d'accepter ou de refuser est
//! prouvé côté serveur ; contre une vraie racine 0.52.0, c'est
//! `asl-cli/tests/repli_bout_en_bout.rs`.

mod banc;

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use ams_proto_http::{Method, StatusCode};
use asl_client::Identite;
use asl_client_tokio::{Annuaire, Attache, Reglages};
use asl_id::{Genre, Identifiant};
use banc::{
    FauxAnnuaire, SansCetteMachine, adresse_morte, lever, lever_a_plusieurs_qui_pousse_sur,
    materiel, reponse_d_annonce,
};

/// Un plafond de recul court : ces essais attendent le recul d'un tour perdu.
const PLAFOND_MS: u64 = 2_000;

/// La cadence de la sonde du retour, serrée pour l'essai.
const RETOUR: Duration = Duration::from_millis(300);

fn alea() -> Arc<dyn Fn() -> [u8; 16] + Send + Sync> {
    Arc::new(|| [0x5A; 16])
}

fn identite() -> Identite {
    let machine = Identifiant::depuis_entropie(Genre::Machine, [0x11; 16]);
    Identite::nouvelle(machine, [0x42; 32]).expect("une identité d'essai")
}

fn annuaire(adresse: std::net::SocketAddr, identite: Identifiant) -> Annuaire {
    Annuaire {
        adresse,
        nom: "localhost".to_owned(),
        identite,
    }
}

/// Le corps d'un `421` qui nomme `local`, à ces adresses littérales.
fn renvoi(local: Identifiant, ports: &[u16]) -> Vec<u8> {
    let adresses: Vec<String> = ports.iter().map(|p| format!("\"127.0.0.1:{p}\"")).collect();
    format!(
        r#"{{"annuaire":"{}","adresses":[{}]}}"#,
        local.texte().as_str(),
        adresses.join(",")
    )
    .into_bytes()
}

async fn jusqu_a(patience_ms: u64, mut condition: impl FnMut() -> bool) -> bool {
    let depart = Instant::now();
    while depart.elapsed() < Duration::from_millis(patience_ms) {
        if condition() {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    condition()
}

/// Une racine 0.52.0, réduite à ce qui compte ici : l'annonce ordinaire est
/// renvoyée vers l'annuaire local ; l'annonce en repli est tenue si le
/// domaine le permet, renvoyée sinon.
#[derive(Clone)]
struct Racine {
    corps: Vec<u8>,
    permis: bool,
    ordinaires: Arc<AtomicUsize>,
    replis: Arc<AtomicUsize>,
}

impl ams_h3::Service for Racine {
    fn serve<'o>(
        &mut self,
        tete: &ams_proto_http::RequestHead<'_>,
        corps: &[u8],
        sortie: &'o mut [u8],
    ) -> ams_h3::Reponse<'o> {
        if !matches!(tete.method(), Method::Post) {
            return FauxAnnuaire.serve(tete, corps, sortie);
        }
        let rendu = match tete.path() {
            b"/v1/annonce" => {
                self.ordinaires.fetch_add(1, Ordering::Relaxed);
                None
            }
            b"/v1/annonce?fallback=roots" => {
                self.replis.fetch_add(1, Ordering::Relaxed);
                self.permis.then(reponse_d_annonce)
            }
            _ => return FauxAnnuaire.serve(tete, corps, sortie),
        };
        let (code, octets) = match rendu {
            Some(reponse) => (StatusCode::OK, reponse),
            None => (
                StatusCode::new(421).expect("un code d'état"),
                self.corps.clone(),
            ),
        };
        let place = sortie.get_mut(..octets.len()).unwrap_or_default();
        place.copy_from_slice(&octets);
        ams_h3::Reponse::new(code, place)
    }
}

/// Un annuaire local qui accepte, et compte ce qu'on lui annonce.
#[derive(Clone)]
struct Local {
    annonces: Arc<AtomicUsize>,
}

impl ams_h3::Service for Local {
    fn serve<'o>(
        &mut self,
        tete: &ams_proto_http::RequestHead<'_>,
        corps: &[u8],
        sortie: &'o mut [u8],
    ) -> ams_h3::Reponse<'o> {
        if matches!(tete.method(), Method::Post) && tete.path() == b"/v1/annonce" {
            self.annonces.fetch_add(1, Ordering::Relaxed);
        }
        FauxAnnuaire.serve(tete, corps, sortie)
    }
}

/// Lève la racine de banc ; rend son adresse, sa tâche, et ses deux compteurs
/// (annonces ordinaires, annonces en repli).
async fn lever_la_racine(
    nom: &str,
    local: Identifiant,
    ports: &[u16],
    permis: bool,
) -> (
    Annuaire,
    tokio::task::JoinHandle<()>,
    Arc<AtomicUsize>,
    Arc<AtomicUsize>,
) {
    let (id_racine, cert, cle) = materiel(nom);
    let ordinaires = Arc::new(AtomicUsize::new(0));
    let replis = Arc::new(AtomicUsize::new(0));
    let (adresse, tache, _) = lever_a_plusieurs_qui_pousse_sur(
        "127.0.0.1:0",
        cert,
        cle,
        Racine {
            corps: renvoi(local, ports),
            permis,
            ordinaires: Arc::clone(&ordinaires),
            replis: Arc::clone(&replis),
        },
    )
    .await;
    (annuaire(adresse, id_racine), tache, ordinaires, replis)
}

#[tokio::test]
async fn un_annuaire_local_muet_fait_tenir_le_bail_par_la_racine_puis_l_on_y_revient() {
    let (id_local, cert_l, cle_l) = materiel("repli-local");
    let mort = adresse_morte().await;
    let (racine, tache_r, ordinaires, replis) =
        lever_la_racine("repli-racine", id_local, &[mort.port()], true).await;

    let reglages = Reglages::nouveaux(vec![racine], PLAFOND_MS)
        .expect("la configuration est bonne")
        .avec_retour(RETOUR);
    let attache = Attache::annoncer(reglages, identite(), vec![b"{}".to_vec()], alea());

    // ── L'ANNUAIRE LOCAL SE TAIT : LA RACINE TIENT LE BAIL ──────────────────
    assert!(
        jusqu_a(15_000, || {
            let etat = attache.etat();
            etat.attachee && etat.en_repli
        })
        .await,
        "la racine aurait dû tenir le bail en repli : {:?}",
        attache.etat()
    );
    let etat = attache.etat();
    assert_eq!(etat.replis, 1);
    assert!(
        etat.renvois >= 1,
        "le renvoi a d'abord été suivi : {etat:?}"
    );
    assert!(ordinaires.load(Ordering::Relaxed) >= 1);
    assert_eq!(replis.load(Ordering::Relaxed), 1);

    // **LE BAIL NE SE LÂCHE PAS** pendant que la sonde cherche : plusieurs
    // cadences passent, et l'attache est toujours celle de la racine.
    tokio::time::sleep(RETOUR.saturating_mul(4)).await;
    let etat = attache.etat();
    assert!(etat.attachee && etat.en_repli, "{etat:?}");
    assert_eq!(etat.attaches, 1, "aucune reconnexion : {etat:?}");

    // ── IL RÉPOND DE NOUVEAU : ON Y VA ──────────────────────────────────────
    let chez_lui = Arc::new(AtomicUsize::new(0));
    let (_, tache_l, _) = lever_a_plusieurs_qui_pousse_sur(
        &mort.to_string(),
        cert_l,
        cle_l,
        Local {
            annonces: Arc::clone(&chez_lui),
        },
    )
    .await;
    assert!(
        jusqu_a(10_000, || {
            let etat = attache.etat();
            etat.attachee && !etat.en_repli && chez_lui.load(Ordering::Relaxed) == 1
        })
        .await,
        "l'attache aurait dû revenir chez l'annuaire local : {:?}",
        attache.etat()
    );
    let etat = attache.etat();
    assert_eq!(etat.attaches, 2);
    assert_eq!(etat.replis, 1);
    assert_eq!(etat.ruptures, 0, "un retour n'est pas une rupture");
    assert_eq!(
        replis.load(Ordering::Relaxed),
        1,
        "chez l'annuaire local, plus rien ne demande le repli"
    );

    tokio::time::timeout(Duration::from_secs(5), attache.retirer())
        .await
        .expect("le retrait ne doit pas pendre");
    tache_l.abort();
    tache_r.abort();
}

#[tokio::test]
async fn sans_le_reglage_du_domaine_le_421_garde_le_comportement_d_avant() {
    let (id_local, _, _) = materiel("refus-local");
    let mort = adresse_morte().await;
    let (racine, tache_r, ordinaires, replis) =
        lever_la_racine("refus-racine", id_local, &[mort.port()], false).await;

    let reglages = Reglages::nouveaux(vec![racine], PLAFOND_MS)
        .expect("la configuration est bonne")
        .avec_retour(RETOUR);
    let attache = Attache::annoncer(reglages, identite(), vec![b"{}".to_vec()], alea());

    // Le repli est demandé — c'est la racine qui décide —, et refusé.
    assert!(
        jusqu_a(15_000, || replis.load(Ordering::Relaxed) >= 1).await,
        "le repli aurait dû être demandé : {:?}",
        attache.etat()
    );
    // **LE `421` EST UN RENVOI COMME UN AUTRE** : on retourne à l'annuaire
    // local, qui se tait, et l'on redemande.
    assert!(
        jusqu_a(15_000, || attache.etat().renvois >= 2).await,
        "{:?}",
        attache.etat()
    );
    let etat = attache.etat();
    assert!(!etat.attachee, "rien n'a tenu le bail : {etat:?}");
    assert!(!etat.en_repli);
    assert_eq!(etat.replis, 0);
    assert!(!etat.abandonnee, "une panne ne fait jamais renoncer");
    assert!(
        ordinaires.load(Ordering::Relaxed) == 1,
        "une fois l'annuaire local tenu pour muet, chaque annonce aux racines \
         demande le repli : {} ordinaires",
        ordinaires.load(Ordering::Relaxed)
    );

    tokio::time::timeout(Duration::from_secs(5), attache.retirer())
        .await
        .expect("le retrait ne doit pas pendre");
    tache_r.abort();
}

#[tokio::test]
async fn un_annuaire_local_qui_repond_pour_refuser_n_est_pas_muet() {
    // **IL RÉPOND** : une poignée de main aboutit, puis la preuve est
    // refusée — une machine qu'il ne connaît pas encore. Le repli n'est pas
    // pour lui : ce n'est pas le silence qu'il casse.
    let (id_local, cert_l, cle_l) = materiel("refusant-local");
    let (local, tache_l) = lever(cert_l, cle_l, SansCetteMachine).await;
    let (racine, tache_r, ordinaires, replis) =
        lever_la_racine("refusant-racine", id_local, &[local.port()], true).await;

    let reglages = Reglages::nouveaux(vec![racine], PLAFOND_MS)
        .expect("la configuration est bonne")
        .avec_retour(RETOUR);
    let attache = Attache::annoncer(reglages, identite(), vec![b"{}".to_vec()], alea());

    assert!(
        jusqu_a(15_000, || ordinaires.load(Ordering::Relaxed) >= 2).await,
        "deux tours au moins : {:?}",
        attache.etat()
    );
    let etat = attache.etat();
    assert_eq!(replis.load(Ordering::Relaxed), 0, "{etat:?}");
    assert!(!etat.attachee && !etat.en_repli, "{etat:?}");

    tokio::time::timeout(Duration::from_secs(5), attache.retirer())
        .await
        .expect("le retrait ne doit pas pendre");
    tache_l.abort();
    tache_r.abort();
}
