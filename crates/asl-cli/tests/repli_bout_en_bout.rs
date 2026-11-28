//! **LE REPLI AUX RACINES, CONTRE UNE VRAIE RACINE ET UN VRAI ANNUAIRE LOCAL**
//! (décision 113) — `asl echo` et l'attache d'`asl-client-tokio`, côte à côte.
//!
//! # CE QUI EST VRAI ICI, ET RIEN N'EST FEINT
//!
//! Deux binaires `asl-server`, de la révision serveur que ce dépôt épingle
//! (`Cargo.toml`, `[workspace.dependencies]`) : une racine, et un annuaire
//! local qui fédère vers elle. Un compte ouvert par la voie mobile, sous une
//! clé d'appareil P-256 ; l'annuaire local enregistré et accepté par un
//! administrateur ; le domaine du compte confié à cet annuaire ; deux machines
//! enrôlées par `asl enroll`. Puis, l'annuaire local éteint :
//!
//! 1. **le domaine ne permet pas le repli** : la racine rend le `421` à
//!    `?fallback=roots`, et ni `asl echo` ni l'attache ne tiennent de bail —
//!    le comportement d'avant ;
//! 2. **le propriétaire le permet** (`roots_fallback`) : la racine tient les
//!    deux baux, et le dit à son journal ; le service se trouve par elle ;
//! 3. **l'annuaire local revient** : les deux y retournent, sans avoir lâché
//!    le bail entre-temps.
//!
//! # POURQUOI IL NE TOURNE PAS AVEC `cargo test`
//!
//! Il lui faut le binaire du serveur, que ce dépôt ne construit pas (il n'en
//! dépend pas, et ne doit pas en dépendre). `scripts/check-repli.sh` le
//! construit à la révision épinglée, puis lance cet essai avec
//! `ASL_SERVER_BIN` et `--ignored` ; la CI le fait sur chaque PR. Il dure
//! une à deux minutes : la sonde du retour a la cadence de production,
//! trente secondes, et c'est délibéré — on éprouve ce qui sera déployé.

use std::io::{BufRead as _, BufReader};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use asl_client::Identite;
use asl_client::appareil::{Plateforme, corps_de_compte};
use asl_client_tokio::{Annuaire, Attache, Connexion, Faute, Reglages, Tenue};
use asl_id::Identifiant;

/// Le plafond de recul de l'attache : celui d'`asl`.
const PLAFOND_MS: u64 = 15_000;

/// Ce qu'un essai attend, au plus, qu'un état soit atteint : deux tours de
/// recul plafonné d'`asl echo` (soixante secondes), et la sonde du retour.
const PATIENCE: Duration = Duration::from_secs(150);

/// Un répertoire de travail, effacé à la fin.
struct Bac(PathBuf);

impl Bac {
    fn neuf() -> Self {
        let ou = std::env::temp_dir().join(format!("asl-repli-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&ou);
        std::fs::create_dir_all(&ou).expect("un répertoire d'essai");
        Self(ou)
    }

    fn chemin(&self, quoi: &str) -> PathBuf {
        self.0.join(quoi)
    }
}

impl Drop for Bac {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Le binaire du serveur, que `scripts/check-repli.sh` a construit.
fn serveur() -> PathBuf {
    PathBuf::from(std::env::var_os("ASL_SERVER_BIN").expect(
        "ASL_SERVER_BIN doit nommer le binaire `asl-server` de la révision épinglée — \
         `scripts/check-repli.sh` le construit et lance cet essai",
    ))
}

/// Un peu d'aléa, sans dépendance : ce que `RandomState` tire du système.
fn alea() -> [u8; 16] {
    use std::hash::{BuildHasher as _, Hasher as _};
    let mut sortie = [0_u8; 16];
    for moitie in sortie.chunks_mut(8) {
        let mut h = std::collections::hash_map::RandomState::new().build_hasher();
        h.write_u64(0);
        moitie.copy_from_slice(&h.finish().to_le_bytes());
    }
    sortie
}

fn alea_partage() -> Arc<dyn Fn() -> [u8; 16] + Send + Sync> {
    Arc::new(alea)
}

/// Frappe une clé d'identité par le binaire, et rend son `n-…`.
fn frapper(chemin: &Path) -> Identifiant {
    let sortie = Command::new(serveur())
        .arg("--new-identity-key")
        .arg(chemin)
        .output()
        .expect("asl-server se lance");
    assert!(
        sortie.status.success(),
        "--new-identity-key : {}",
        String::from_utf8_lossy(&sortie.stderr)
    );
    let octets: [u8; 32] = std::fs::read(chemin.with_extension("key.pub"))
        .expect("la clé publique est écrite à côté")
        .as_slice()
        .try_into()
        .expect("trente-deux octets bruts");
    let publique = asl_cle::ClePublique::depuis_octets(octets).expect("un point valide");
    asl_cle::identifiant_de_racine(&publique)
}

/// Un annuaire qui tourne, et ce qu'il écrit à son journal.
struct Serveur {
    enfant: Child,
    port: u16,
    journal: Arc<Mutex<Vec<String>>>,
    nom: &'static str,
}

impl Serveur {
    /// Lance `asl-server` avec ces arguments, et attend qu'il écoute.
    fn lancer(nom: &'static str, arguments: &[&str]) -> Self {
        let mut enfant = Command::new(serveur())
            .args(["--attestation", "optional"])
            .args(arguments)
            .stderr(Stdio::piped())
            .spawn()
            .expect("asl-server se lance");
        let mut lignes = BufReader::new(enfant.stderr.take().expect("sa sortie d'erreur")).lines();
        let journal = Arc::new(Mutex::new(Vec::new()));
        let port = lignes
            .find_map(|ligne| {
                let ligne = ligne.ok()?;
                eprintln!("[{nom}] {ligne}");
                journal.lock().ok()?.push(ligne.clone());
                let apres = ligne.split("écoute sur ").nth(1)?;
                apres
                    .split(' ')
                    .next()?
                    .parse::<SocketAddr>()
                    .ok()
                    .map(|ou| ou.port())
            })
            .expect("le serveur dit où il écoute avant de servir");
        let suite = Arc::clone(&journal);
        std::thread::spawn(move || {
            for ligne in lignes.map_while(Result::ok) {
                eprintln!("[{nom}] {ligne}");
                if let Ok(mut journal) = suite.lock() {
                    journal.push(ligne);
                }
            }
        });
        Self {
            enfant,
            port,
            journal,
            nom,
        }
    }

    fn adresse(&self) -> SocketAddr {
        SocketAddr::from(([127, 0, 0, 1], self.port))
    }

    /// Le journal porte-t-il une ligne qui contient tous ces morceaux ?
    fn a_dit(&self, morceaux: &[&str]) -> bool {
        self.journal.lock().is_ok_and(|lignes| {
            lignes
                .iter()
                .any(|ligne| morceaux.iter().all(|morceau| ligne.contains(morceau)))
        })
    }

    /// L'éteint par `SIGTERM` — ce que systemd envoie —, et attend sa sortie.
    fn eteindre(mut self) {
        let _ = Command::new("kill")
            .arg("-TERM")
            .arg(self.enfant.id().to_string())
            .status();
        let depart = Instant::now();
        while depart.elapsed() < Duration::from_secs(30) {
            if let Ok(Some(_)) = self.enfant.try_wait() {
                eprintln!("[{}] éteint", self.nom);
                return;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        let _ = self.enfant.kill();
        let _ = self.enfant.wait();
    }
}

impl Drop for Serveur {
    fn drop(&mut self) {
        let _ = self.enfant.kill();
        let _ = self.enfant.wait();
    }
}

/// Un port UDP libre sur la boucle locale — celui de l'annuaire local, qui
/// doit être le même à chaque démarrage : c'est son locateur.
fn port_libre() -> u16 {
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").expect("une socket");
    socket.local_addr().expect("une adresse").port()
}

/// La valeur texte de `"cle":"…"` dans ce JSON, la première.
fn valeur(json: &str, cle: &str) -> String {
    let motif = format!("\"{cle}\":\"");
    let (_, apres) = json
        .split_once(&motif)
        .unwrap_or_else(|| panic!("pas de `{cle}` dans {json}"));
    let (texte, _) = apres.split_once('"').expect("une chaîne fermée");
    texte.to_owned()
}

/// Le téléphone du propriétaire : une connexion tenue, sous sa clé
/// d'appareil.
struct Telephone(Tenue);

impl Telephone {
    async fn requete(&self, methode: &str, chemin: &str, corps: &str) -> (u16, String) {
        let reponse = self
            .0
            .requete(methode, chemin, corps.as_bytes())
            .await
            .unwrap_or_else(|quoi| panic!("{methode} {chemin} : {quoi}"));
        let texte = String::from_utf8_lossy(&reponse.corps).into_owned();
        eprintln!(
            "[téléphone] {methode} {chemin} → {} {texte}",
            reponse.statut
        );
        (reponse.statut, texte)
    }
}

/// Ouvre un compte sur cette racine par la voie mobile, plate-forme `Aucune`.
async fn ouvrir_un_compte(racine: SocketAddr, n_racine: Identifiant) -> (Identifiant, Telephone) {
    let mut connexion = Connexion::ouvrir(racine, "localhost", n_racine, &alea)
        .await
        .expect("la racine répond");
    let secrete =
        asl_cle::CleSecreteAppareil::depuis_entropie([0xA1; 32]).expect("un scalaire valide");
    let defi = connexion.defi().await.expect("un défi");
    let preuve = secrete.prouver_la_possession(&defi, &connexion.liaison());
    let mut corps = vec![0_u8; asl_api::corps::COMPTE_CORPS_MAX];
    let combien = corps_de_compte(
        Plateforme::Aucune,
        &secrete.publique().octets(),
        preuve.octets(),
        &[],
        &mut corps,
    )
    .expect("un corps sans attestation");
    corps.truncate(combien);
    let cree = connexion
        .creer_compte(&corps)
        .await
        .expect("le compte est créé");
    (cree.compte, Telephone(Tenue::tenir(connexion)))
}

/// `asl`, contre cette racine, dans ce répertoire d'état — UPnP coupé.
fn asl(racine: &str, etat: &Path) -> Command {
    let mut commande = Command::new(env!("CARGO_BIN_EXE_asl"));
    commande
        .arg("--directory")
        .arg(racine)
        .arg("--state")
        .arg(etat)
        .env_remove("ASL_DIRECTORY")
        .env_remove("ASL_ROOTS")
        .env_remove("ASL_STATE")
        .env_remove("ASL_ECHO_SSDP")
        .env("ASL_ECHO_UPNP", "0")
        .env("ASL_TIMEOUT", "5");
    commande
}

/// Relit l'identité qu'`asl enroll` a écrite (`machine = …`, `graine = …`).
fn lire_l_identite(etat: &Path) -> Identite {
    let texte = std::fs::read_to_string(etat.join("identite")).expect("l'identité est écrite");
    let champ = |nom: &str| {
        texte
            .lines()
            .find_map(|ligne| ligne.strip_prefix(&format!("{nom} = ")))
            .unwrap_or_else(|| panic!("pas de `{nom}` dans l'identité"))
            .trim()
            .to_owned()
    };
    let machine = Identifiant::analyser(&champ("machine")).expect("un m-…");
    let hexa = champ("graine");
    let mut graine = [0_u8; 32];
    for (octet, paire) in graine.iter_mut().zip(hexa.as_bytes().chunks(2)) {
        let paire = std::str::from_utf8(paire).expect("ASCII");
        *octet = u8::from_str_radix(paire, 16).expect("hexadécimal");
    }
    Identite::nouvelle(machine, graine).expect("une identité")
}

/// Attend que cette condition tienne.
async fn jusqu_a(quoi: &str, mut condition: impl FnMut() -> bool) {
    let depart = Instant::now();
    while !condition() {
        assert!(
            depart.elapsed() < PATIENCE,
            "au bout de {PATIENCE:?}, toujours pas : {quoi}"
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    eprintln!("[essai] après {:?} : {quoi}", depart.elapsed());
}

/// La sortie d'un `asl echo`, lue au fil de l'eau.
struct Echo {
    enfant: Child,
    sortie: Arc<Mutex<String>>,
}

impl Echo {
    fn lancer(racine: &str, etat: &Path) -> Self {
        let mut enfant = asl(racine, etat)
            .arg("echo")
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("asl echo se lance");
        let sortie = Arc::new(Mutex::new(String::new()));
        for flux in [
            Box::new(enfant.stdout.take().expect("stdout")) as Box<dyn std::io::Read + Send>,
            Box::new(enfant.stderr.take().expect("stderr")),
        ] {
            let suite = Arc::clone(&sortie);
            std::thread::spawn(move || {
                let mut lecteur = BufReader::new(flux);
                let mut ligne = String::new();
                while lecteur.read_line(&mut ligne).is_ok_and(|lus| lus > 0) {
                    eprint!("[asl echo] {ligne}");
                    if let Ok(mut tout) = suite.lock() {
                        tout.push_str(&ligne);
                    }
                    ligne.clear();
                }
            });
        }
        Self { enfant, sortie }
    }

    fn a_dit(&self, morceau: &str) -> bool {
        self.sortie.lock().is_ok_and(|tout| tout.contains(morceau))
    }

    /// Combien de fois il a dit ce morceau.
    fn compte(&self, morceau: &str) -> usize {
        self.sortie
            .lock()
            .map_or(0, |tout| tout.matches(morceau).count())
    }

    fn arreter(mut self) {
        let _ = Command::new("kill")
            .arg("-INT")
            .arg(self.enfant.id().to_string())
            .status();
        let depart = Instant::now();
        while depart.elapsed() < Duration::from_secs(10) {
            if let Ok(Some(_)) = self.enfant.try_wait() {
                return;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        let _ = self.enfant.kill();
        let _ = self.enfant.wait();
    }
}

impl Drop for Echo {
    fn drop(&mut self) {
        let _ = self.enfant.kill();
        let _ = self.enfant.wait();
    }
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "il faut le binaire du serveur : scripts/check-repli.sh"]
async fn le_repli_aux_racines_de_bout_en_bout() {
    let bac = Bac::neuf();

    // ── LES DEUX ANNUAIRES ET L'EXPLOITANT ──────────────────────────────────
    let cle_racine = bac.chemin("racine.key");
    let cle_local = bac.chemin("local.key");
    let n_racine = frapper(&cle_racine);
    let n_local = frapper(&cle_local);
    let exploitant = bac.chemin("exploitant.key");
    let frappe = Command::new(serveur())
        .arg("--new-operator-key")
        .arg(&exploitant)
        .output()
        .expect("asl-server se lance");
    assert!(frappe.status.success(), "{frappe:?}");

    let racine = Serveur::lancer(
        "racine",
        &[
            "--store",
            bac.chemin("racine.redb").to_str().expect("utf-8"),
            "--identity-key",
            cle_racine.to_str().expect("utf-8"),
            "--port",
            "0",
            "--operator-key",
            exploitant
                .with_extension("key.pub")
                .to_str()
                .expect("utf-8"),
        ],
    );
    let vers_la_racine = format!("{}={}", racine.adresse(), n_racine.texte().as_str());

    // ── LE COMPTE, SON ADMINISTRATEUR, ET L'ANNUAIRE LOCAL ACCEPTÉ ──────────
    let (compte, telephone) = ouvrir_un_compte(racine.adresse(), n_racine).await;
    let nomme = Command::new(serveur())
        .args(["--add-admin", compte.texte().as_str()])
        .args(["--directory", &vers_la_racine])
        .arg("--operator-secret")
        .arg(&exploitant)
        .output()
        .expect("asl-server se lance");
    assert!(
        nomme.status.success(),
        "--add-admin : {}",
        String::from_utf8_lossy(&nomme.stderr)
    );
    let port_local = port_libre();
    let locateur = format!("127.0.0.1:{port_local}");
    let (statut, rendu) = telephone
        .requete(
            "POST",
            "/v1/annuaires",
            &format!(r#"{{"adresse":"{locateur}"}}"#),
        )
        .await;
    assert_eq!(statut, 201, "{rendu}");
    let inscrit = Command::new(serveur())
        .args(["--register", &valeur(&rendu, "code")])
        .args(["--directory", &vers_la_racine])
        .arg("--identity-key")
        .arg(&cle_local)
        .output()
        .expect("asl-server se lance");
    assert!(
        inscrit.status.success(),
        "--register : {}",
        String::from_utf8_lossy(&inscrit.stderr)
    );
    let (statut, rendu) = telephone
        .requete(
            "POST",
            &format!("/v1/inscriptions/{}/decision", n_local.texte().as_str()),
            r#"{"accepte":true}"#,
        )
        .await;
    assert_eq!(statut, 204, "{rendu}");
    let (statut, domaines) = telephone.requete("GET", "/v1/domaines", "").await;
    assert_eq!(statut, 200, "{domaines}");
    let domaine = valeur(&domaines, "domaine");
    let hebergeur = format!("/v1/domaines/{domaine}/hebergeur");
    let (statut, rendu) = telephone
        .requete(
            "PUT",
            &hebergeur,
            &format!(r#"{{"annuaire":"{}"}}"#, n_local.texte().as_str()),
        )
        .await;
    assert_eq!(statut, 204, "{rendu}");

    // ── DEUX MACHINES DU DOMAINE : L'ÉCHO, ET UN DAEMON TIERS ───────────────
    let etat_echo = bac.chemin("echo");
    let etat_daemon = bac.chemin("daemon");
    let mut machines = Vec::new();
    for (nom, etat) in [("echo", &etat_echo), ("daemon", &etat_daemon)] {
        let (statut, rendu) = telephone
            .requete(
                "POST",
                "/v1/machines",
                &format!(r#"{{"nom":"{nom}","capacites":["annonce","lecture"]}}"#),
            )
            .await;
        assert_eq!(statut, 201, "{rendu}");
        let machine = valeur(&rendu, "machine");
        let code = valeur(&rendu, "code");
        let (statut, rendu) = telephone
            .requete(
                "PUT",
                &format!("/v1/machines/{machine}/domaine"),
                &format!(r#"{{"domaine":"{domaine}"}}"#),
            )
            .await;
        assert_eq!(statut, 204, "{rendu}");
        std::fs::create_dir_all(etat).expect("le répertoire d'état");
        let sortie = asl(&vers_la_racine, etat)
            .args(["enroll", &code])
            .output()
            .expect("asl enroll se lance");
        assert!(
            sortie.status.success(),
            "asl enroll : {}{}",
            String::from_utf8_lossy(&sortie.stdout),
            String::from_utf8_lossy(&sortie.stderr)
        );
        machines.push(machine);
    }
    let (m_echo, m_daemon) = (machines[0].clone(), machines[1].clone());
    let identite_daemon = lire_l_identite(&etat_daemon);

    // ── L'ANNUAIRE LOCAL, UNE PREMIÈRE FOIS : IL APPREND LE DOMAINE ─────────
    let lancer_le_local = || {
        Serveur::lancer(
            "local",
            &[
                "--store",
                bac.chemin("local.redb").to_str().expect("utf-8"),
                "--identity-key",
                cle_local.to_str().expect("utf-8"),
                "--port",
                &port_local.to_string(),
                "--federation",
                &vers_la_racine,
                "--locator",
                &locateur,
            ],
        )
    };
    let local = lancer_le_local();
    let chez_lui: SocketAddr = locateur.parse().expect("une adresse");
    let depart = Instant::now();
    loop {
        // Il connaît la machine quand il accepte sa preuve.
        if let Ok(mut connexion) = Connexion::ouvrir(chez_lui, "localhost", n_local, &alea).await
            && connexion.authentifier(&identite_daemon).await.is_ok()
        {
            let _ = connexion.fermer().await;
            break;
        }
        assert!(
            depart.elapsed() < Duration::from_secs(60),
            "l'annuaire local n'a jamais appris la machine"
        );
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    eprintln!("[essai] l'annuaire local connaît les machines du domaine");
    local.eteindre();

    // ── 1. LE DOMAINE NE PERMET PAS LE REPLI : LE `421`, COMME AVANT ────────
    let mut connexion = Connexion::ouvrir(racine.adresse(), "localhost", n_racine, &alea)
        .await
        .expect("la racine répond");
    connexion
        .authentifier(&identite_daemon)
        .await
        .expect("la racine connaît la machine");
    let nom = asl_proto::NomService::analyser("depot").expect("un nom de service");
    let points = [asl_proto::PointEcoute::nouveau(
        asl_proto::Protocole::Tcp,
        asl_proto::Port::analyser("49152").expect("un port"),
    )];
    let locales = [connexion.locale().expect("une adresse locale").ip()];
    let annonce = identite_daemon
        .annoncer(nom, &points, &locales)
        .expect("une annonce");
    assert!(
        matches!(
            connexion.annoncer_en_repli(&annonce).await,
            Err(Faute::Renvoye(_))
        ),
        "sans `roots_fallback`, la racine renvoie même en repli"
    );
    let _ = connexion.fermer().await;
    let encodee = asl_client_tokio::encoder(&annonce).expect("encodée");

    let echo = Echo::lancer(&vers_la_racine, &etat_echo);
    let reglages = Reglages::nouveaux(
        vec![Annuaire {
            adresse: racine.adresse(),
            nom: "localhost".to_owned(),
            identite: n_racine,
        }],
        PLAFOND_MS,
    )
    .expect("la configuration est bonne");
    let attache = Attache::annoncer(
        reglages,
        lire_l_identite(&etat_daemon),
        vec![encodee],
        alea_partage(),
    );

    jusqu_a(
        "l'écho et l'attache ont trouvé l'annuaire local muet deux fois",
        || echo.compte("l'annuaire local ne répond pas") >= 2 && attache.etat().renvois >= 2,
    )
    .await;
    let etat = attache.etat();
    eprintln!("[essai] attache, domaine sans repli : {etat:?}");
    assert!(
        !etat.attachee && !etat.en_repli && etat.replis == 0,
        "{etat:?}"
    );
    assert!(
        !echo.a_dit("repli aux racines"),
        "l'écho ne s'est pas replié"
    );
    assert!(
        !racine.a_dit(&["repli aux racines"]),
        "la racine n'a tenu aucun bail en repli"
    );

    // ── 2. LE PROPRIÉTAIRE PERMET LE REPLI : LA RACINE TIENT LES BAUX ───────
    let (statut, rendu) = telephone
        .requete(
            "PUT",
            &hebergeur,
            &format!(
                r#"{{"annuaire":"{}","roots_fallback":true}}"#,
                n_local.texte().as_str()
            ),
        )
        .await;
    assert_eq!(statut, 204, "{rendu}");
    let (_, domaines) = telephone.requete("GET", "/v1/domaines", "").await;
    assert!(
        domaines.contains(r#""roots_fallback":"allowed""#),
        "{domaines}"
    );

    jusqu_a("la racine tient les deux baux en repli", || {
        let etat = attache.etat();
        echo.a_dit("repli aux racines : l'annuaire local ne répond pas")
            && echo.a_dit(&format!(
                "bail           tenu par {}",
                n_racine.texte().as_str()
            ))
            && etat.attachee
            && etat.en_repli
    })
    .await;
    eprintln!("[essai] attache, en repli : {:?}", attache.etat());
    jusqu_a("le journal de la racine dit les deux replis", || {
        racine.a_dit(&["repli aux racines", &m_echo])
            && racine.a_dit(&["repli aux racines", &m_daemon])
    })
    .await;
    for machine in [&m_echo, &m_daemon] {
        let (statut, services) = telephone
            .requete("GET", &format!("/v1/machines/{machine}/services"), "")
            .await;
        assert!(
            statut == 200 && services.contains(r#""etat":"annonce""#),
            "le service de {machine} se trouve par la racine : {statut} {services}"
        );
    }
    let attaches_en_repli = attache.etat().attaches;

    // ── 3. L'ANNUAIRE LOCAL REVIENT : ON Y RETOURNE ─────────────────────────
    let local = lancer_le_local();
    jusqu_a(
        "l'écho et l'attache sont revenus chez l'annuaire local",
        || {
            let etat = attache.etat();
            echo.a_dit("repli aux racines : l'annuaire local répond de nouveau")
                && echo.a_dit(&format!(
                    "bail           tenu par {}",
                    n_local.texte().as_str()
                ))
                && etat.attachee
                && !etat.en_repli
                && etat.attaches > attaches_en_repli
        },
    )
    .await;
    let etat = attache.etat();
    eprintln!("[essai] attache, revenue : {etat:?}");
    assert_eq!(etat.replis, 1, "un seul repli : {etat:?}");
    assert_eq!(etat.ruptures, 0, "le bail n'a jamais été lâché : {etat:?}");
    assert_eq!(
        attache.annuaire_local().as_deref(),
        Some(n_local.texte().as_str())
    );

    tokio::time::timeout(Duration::from_secs(5), attache.retirer())
        .await
        .expect("le retrait ne doit pas pendre");
    echo.arreter();
    telephone.0.fermer().await;
    local.eteindre();
    racine.eteindre();
}
