//! Le banc : un vrai serveur QUIC et HTTP/3, sur une vraie socket.
//!
//! # POURQUOI CE MODULE EST PARTAGÉ
//!
//! Deux fichiers d'essais en ont besoin — celui du transport et celui de la
//! reprise —, et un banc recopié est un banc qui diverge : le jour où l'un des
//! deux corrige une poignée de main, l'autre continue d'éprouver l'ancienne.
//!
//! # CE QUE CE BANC EST, ET CE QU'IL N'EST PAS
//!
//! Le TRANSPORT y est vrai : la même poignée de main, le même cadrage, les mêmes
//! flux qu'en production, et il refuse ce qu'un annuaire refuserait. C'est ce
//! qu'on veut éprouver ici.
//!
//! **La SÉMANTIQUE, elle, est feinte** : [`FauxAnnuaire`] rend les codes qu'il
//! faut sans rien vérifier — il n'a ni registre, ni clés, ni sessions. Ce qu'il
//! permet de prouver est l'enchaînement du client (s'authentifier, puis
//! annoncer, et tout refaire à chaque reconnexion), jamais que l'annuaire a
//! raison de répondre cela. Cette preuve-là est dans le dépôt serveur, sous son
//! régime de couverture.

#![allow(dead_code)]

use std::net::SocketAddr;
use std::sync::Arc;

use ams_proto_http::{Method, StatusCode};
use ams_proto_quic::StreamId;
use tokio::net::UdpSocket;

/// Ce que le banc répond : le chemin qu'on lui a demandé.
pub struct Echo;

impl ams_h3::Service for Echo {
    fn serve<'o>(
        &mut self,
        tete: &ams_proto_http::RequestHead<'_>,
        corps: &[u8],
        sortie: &'o mut [u8],
    ) -> ams_h3::Reponse<'o> {
        let chemin = tete.path();
        let combien = chemin.len().min(sortie.len());
        sortie
            .get_mut(..combien)
            .expect("la borne vient d'être prise")
            .copy_from_slice(chemin.get(..combien).unwrap_or_default());
        let fin = combien.saturating_add(corps.len()).min(sortie.len());
        let place = sortie.get_mut(combien..fin).unwrap_or_default();
        let pris = place.len();
        place.copy_from_slice(corps.get(..pris).unwrap_or_default());
        ams_h3::Reponse::new(StatusCode::OK, sortie.get(..fin).unwrap_or_default())
    }
}

/// Un annuaire qui rend les bons codes, et ne vérifie rien.
///
/// **IL DIT TOUJOURS OUI**, et c'est ce qu'on lui demande : ce qui est éprouvé
/// avec lui est que le client s'authentifie AVANT d'annoncer, et qu'il refait
/// les deux à chaque reconnexion. Un annuaire qui refuserait ne prouverait que
/// la moitié de cela.
#[derive(Debug, Default, Clone, Copy)]
pub struct FauxAnnuaire;

impl ams_h3::Service for FauxAnnuaire {
    fn serve<'o>(
        &mut self,
        tete: &ams_proto_http::RequestHead<'_>,
        _corps: &[u8],
        sortie: &'o mut [u8],
    ) -> ams_h3::Reponse<'o> {
        // **LE FLUX DES VERDICTS : UNE RÉPONSE QUI NE SE TERMINE PAS.**
        //
        // C'est ce que fait l'annuaire (`protocole.md` §1.4) : il répond, garde
        // le flux ouvert, et y écrit un objet à chaque verdict.
        if matches!(tete.method(), Method::Get) && tete.path() == b"/v1/poussees" {
            return ams_h3::Reponse::new(StatusCode::OK, &[]).tenue();
        }
        // **CE QUE L'ANNUAIRE VOIT DE NOUS**, et il le rend sans preuve : la
        // question ne porte que sur la connexion qui la pose.
        if matches!(tete.method(), Method::Get) && tete.path() == b"/v1/vu" {
            let corps = br#"{"adresse":"2001:db8::1c2d","port":49152,"famille":6}"#;
            let place = sortie.get_mut(..corps.len()).unwrap_or_default();
            place.copy_from_slice(corps);
            return ams_h3::Reponse::new(StatusCode::OK, place);
        }
        // **LA VOIE MACHINE, SANS RIEN VÉRIFIER** : qui je suis, mes machines,
        // les appareils de mon compte — de quoi éprouver que le client demande
        // la bonne chose au bon chemin, et lit ce qui revient.
        if matches!(tete.method(), Method::Get) {
            let chemin = tete.path();
            let mes_machines = format!(
                "/v1/utilisateurs/{}/machines",
                proprietaire().texte().as_str()
            );
            let corps: Option<String> = if chemin == b"/v1/moi" {
                Some(format!(
                    r#"{{"machine":"{}","proprietaire":"{}"}}"#,
                    machine().texte().as_str(),
                    proprietaire().texte().as_str()
                ))
            } else if chemin == mes_machines.as_bytes() {
                Some(format!(
                    r#"[{{"machine":"{}","nom":"grenier"}}]"#,
                    machine().texte().as_str()
                ))
            } else if chemin.starts_with(b"/v1/utilisateurs/") && chemin.ends_with(b"/machines") {
                // Un autre compte : rien d'accordé, une liste vide (C9).
                Some("[]".to_owned())
            } else if chemin == b"/v1/replication" {
                // La voie vers l'autre racine, telle que `asl-session` l'écrit :
                // ouverte, et vingt-deux opérations pas encore appliquées.
                Some(format!(
                    r#"{{"pair":"{}","voie":"ouverte","compteur":4812,"applique":4790}}"#,
                    pair().texte().as_str()
                ))
            } else if chemin == b"/v1/moi/appareils" {
                Some(format!(
                    concat!(
                        r#"[{{"appareil":"{}","attestation":"aucune","revoque":false,"plateforme":"macos","modele":"MacBookPro15,2"}},"#,
                        r#"{{"appareil":"{}","attestation":"android","revoque":true}}]"#
                    ),
                    appareil(1).texte().as_str(),
                    appareil(2).texte().as_str()
                ))
            } else {
                // Les domaines (serveur 0.39.0) : une liste, une recherche
                // par alias, un détail, les services d'une machine.
                domaines_du_banc(chemin)
            };
            if let Some(corps) = corps {
                let place = sortie.get_mut(..corps.len()).unwrap_or_default();
                place.copy_from_slice(corps.as_bytes());
                return ams_h3::Reponse::new(StatusCode::OK, place);
            }
        }
        let (code, combien) = match (tete.method(), tete.path()) {
            // Un défi : trente-deux octets, ni plus ni moins.
            (Method::Get, b"/v1/defi") => (StatusCode::OK, asl_cle::DEFI_OCTETS),
            // La preuve est acceptée, et il n'y a rien à dire de plus.
            (Method::Post, b"/v1/defi") => (StatusCode::NO_CONTENT, 0),
            // **UNE VRAIE RÉPONSE, ET NON QUATRE OCTETS DE REMPLISSAGE.**
            // Elle portait `[0x5A; 4]`, ce qui suffisait tant que personne ne la
            // LISAIT. Le client y prend maintenant la cadence de maintien — et
            // un banc qui rendrait n'importe quoi laisserait ce chemin-là
            // silencieusement mort.
            (Method::Post, b"/v1/annonce") => {
                let corps = reponse_d_annonce();
                let place = sortie.get_mut(..corps.len()).unwrap_or_default();
                place.copy_from_slice(&corps);
                return ams_h3::Reponse::new(StatusCode::OK, place);
            }
            _ => (StatusCode::NOT_FOUND, 0),
        };
        let place = sortie.get_mut(..combien).unwrap_or_default();
        place.fill(0x5A);
        ams_h3::Reponse::new(code, place)
    }
}

/// Un annuaire qui ne connaît pas cette machine : `401` à la preuve.
///
/// # CE QU'IL SERT À ÉPROUVER
///
/// `replication.md` §6 : une machine tout juste enrôlée chez une racine n'est
/// pas encore connue de l'autre, et celle-ci refuse sa preuve. **Ce refus n'est
/// pas définitif** — il faut essayer l'autre, puis reculer. Sans un banc qui
/// sache dire non, cette nuance ne se prouverait qu'en débranchant un vrai
/// annuaire au bon moment.
///
/// Il répond comme [`FauxAnnuaire`] à tout le reste : ce qu'on veut isoler est
/// le refus d'authentification, pas une panne.
pub struct SansCetteMachine;

impl ams_h3::Service for SansCetteMachine {
    fn serve<'o>(
        &mut self,
        tete: &ams_proto_http::RequestHead<'_>,
        corps: &[u8],
        sortie: &'o mut [u8],
    ) -> ams_h3::Reponse<'o> {
        if matches!(tete.method(), Method::Post) && tete.path() == b"/v1/defi" {
            return ams_h3::Reponse::new(StatusCode::UNAUTHORIZED, &[]);
        }
        FauxAnnuaire.serve(tete, corps, sortie)
    }
}

/// La machine que le faux annuaire croit être celle de toute connexion.
pub fn machine() -> asl_id::Identifiant {
    asl_id::Identifiant::depuis_entropie(asl_id::Genre::Machine, [0x4D; 16])
}

/// Le compte qui la possède.
pub fn proprietaire() -> asl_id::Identifiant {
    asl_id::Identifiant::depuis_entropie(asl_id::Genre::Utilisateur, [0x55; 16])
}

/// L'autre racine, telle que le faux annuaire la nomme.
pub fn pair() -> asl_id::Identifiant {
    asl_id::Identifiant::depuis_entropie(asl_id::Genre::Annuaire, [0x4E; 16])
}

/// Le `n`-ième appareil de ce compte.
pub fn appareil(n: u8) -> asl_id::Identifiant {
    asl_id::Identifiant::depuis_entropie(asl_id::Genre::Appareil, [n; 16])
}

/// L'horloge que la pile attend : des microsecondes.
fn maintenant() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|ecoule| u64::try_from(ecoule.as_micros()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

/// Lève un annuaire de banc : une connexion à la fois, ce qui suffit ici.
pub async fn lever<S>(
    chaine: Vec<u8>,
    cle: Vec<u8>,
    service: S,
) -> (SocketAddr, tokio::task::JoinHandle<()>)
where
    S: ams_h3::Service + Send + 'static,
{
    let (adresse, tache, _) = lever_qui_pousse(chaine, cle, service).await;
    (adresse, tache)
}

/// Le même, avec de quoi pousser un verdict quand l'essai le décide.
///
/// **LE BANC NE POUSSE PAS TOUT SEUL**, et c'est ce qu'on veut éprouver : un
/// verdict arrive quand une sonde a fini, c'est-à-dire à un moment que le client
/// ne choisit pas. Un banc qui pousserait à l'établissement ne prouverait que le
/// cas facile.
pub async fn lever_qui_pousse<S>(
    chaine: Vec<u8>,
    cle: Vec<u8>,
    mut service: S,
) -> (
    SocketAddr,
    tokio::task::JoinHandle<()>,
    tokio::sync::mpsc::UnboundedSender<Vec<u8>>,
)
where
    S: ams_h3::Service + Send + 'static,
{
    let (voie, mut a_pousser) = tokio::sync::mpsc::unbounded_channel::<Vec<u8>>();
    let socket = UdpSocket::bind("127.0.0.1:0").await.expect("une socket");
    let adresse = socket.local_addr().expect("une adresse");

    let tache = tokio::spawn(async move {
        let mut config = ams_tls::quic_server_config(&chaine, &cle).expect("la paire est bonne");
        config.alpn_protocols = ams_tls::alpn_h3();
        let config = Arc::new(config);

        let mut connexion: Option<ams_quic_tls::Connection> = None;
        let mut h3 = ams_h3::Http3::new();
        let mut recu = vec![0_u8; 1_500];
        let mut place = vec![0_u8; 1_500];
        // **ON RETIENT À QUI L'ON PARLE** : une poussée part hors d'un
        // datagramme reçu, donc sans adresse sous la main.
        let mut dernier_pair: Option<((), SocketAddr)> = None;

        loop {
            let attente = tokio::time::Duration::from_millis(50);
            let arrivee = tokio::time::timeout(attente, socket.recv_from(&mut recu)).await;

            if let Ok(Ok((lus, pair))) = arrivee {
                dernier_pair = Some(((), pair));
                let mut datagramme = recu.get(..lus).unwrap_or_default().to_vec();
                if connexion.is_none() {
                    let Ok(entrant) = ams_quic::Incoming::read(&datagramme, 0) else {
                        continue;
                    };
                    let local = ams_proto_quic::ConnectionId::new(&[9_u8; 8])
                        .expect("un identifiant qui tient");
                    let mut neuve = ams_quic_tls::Connection::accept(
                        Arc::clone(&config),
                        &entrant,
                        local,
                        entrant.source(),
                        ams_quic_tls::INACTIVITE_US,
                        maintenant(),
                    )
                    .expect("le serveur accepte");
                    neuve
                        .on_datagram(&mut datagramme, maintenant())
                        .expect("le premier datagramme");
                    connexion = Some(neuve);
                } else if let Some(quic) = connexion.as_mut() {
                    let _ = quic.on_datagram(&mut datagramme, maintenant());
                }

                if let Some(quic) = connexion.as_mut() {
                    if quic.is_established() {
                        let mut pont = asl_client_tokio::Pont(quic);
                        let _ = h3.on_established(&mut pont);
                    }
                    let vivants: Vec<StreamId> = quic.streams_alive().collect();
                    for flux in vivants {
                        let mut pont = asl_client_tokio::Pont(quic);
                        let _ = h3.on_readable(&mut pont, &mut service, flux);
                    }
                }

                if let Some(quic) = connexion.as_mut() {
                    loop {
                        match quic.poll_transmit(&mut place, maintenant()) {
                            Ok(0) | Err(_) => break,
                            Ok(ecrit) => {
                                let _ = socket
                                    .send_to(place.get(..ecrit).unwrap_or_default(), pair)
                                    .await;
                            }
                        }
                    }
                }
            } else if let Some(quic) = connexion.as_mut() {
                quic.on_timeout(maintenant());
            }

            // ── CE QUE L'ESSAI A DEMANDÉ DE POUSSER ─────────────────────────
            if let Some(quic) = connexion.as_mut() {
                // **ON NE VIDE LA VOIE QUE SI L'ON A OÙ ÉCRIRE.** Sans cela, un
                // essai qui pousse avant que le client ait demandé le flux verrait
                // sa poussée consommée et jetée — et l'essai échouerait pour une
                // faute du banc, pas du code.
                let tenus: Vec<StreamId> = h3.tenus().to_vec();
                let mut a_ecrit = false;
                if !tenus.is_empty() {
                    while let Ok(octets) = a_pousser.try_recv() {
                        for flux in &tenus {
                            let mut pont = asl_client_tokio::Pont(quic);
                            let _ = h3.pousser(&mut pont, *flux, &octets);
                            a_ecrit = true;
                        }
                    }
                }
                if let Some(((), pair)) = dernier_pair.filter(|_| a_ecrit) {
                    loop {
                        match quic.poll_transmit(&mut place, maintenant()) {
                            Ok(0) | Err(_) => break,
                            Ok(ecrit) => {
                                let _ = socket
                                    .send_to(place.get(..ecrit).unwrap_or_default(), pair)
                                    .await;
                            }
                        }
                    }
                }
            }
        }
    });

    (adresse, tache, voie)
}

/// Encode en PEM — ce que `ams_tls::quic_server_config` lit.
pub fn pem(etiquette: &str, der: &[u8]) -> Vec<u8> {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    // Sans arithmétique libre : trois octets donnent vingt-quatre bits, lus
    // par quatre décalages fixes.
    const DECALAGES_OCTETS: [u32; 3] = [16, 8, 0];
    const DECALAGES_SIGNES: [u32; 4] = [18, 12, 6, 0];
    let mut b64 = Vec::new();
    for bloc in der.chunks(3) {
        let n = bloc
            .iter()
            .zip(DECALAGES_OCTETS)
            .fold(0_u32, |acc, (&o, decalage)| {
                acc | (u32::from(o) << decalage)
            });
        for (i, decalage) in DECALAGES_SIGNES.into_iter().enumerate() {
            if i <= bloc.len() {
                let rang = usize::try_from((n >> decalage) & 0x3f).expect("six bits");
                b64.push(TABLE[rang]);
            } else {
                b64.push(b'=');
            }
        }
    }
    let mut sortie = format!("-----BEGIN {etiquette}-----\n").into_bytes();
    for ligne in b64.chunks(64) {
        sortie.extend_from_slice(ligne);
        sortie.push(b'\n');
    }
    sortie.extend_from_slice(format!("-----END {etiquette}-----\n").as_bytes());
    sortie
}

/// Le certificat d'identité et sa clé, en PEM : ce que sert un annuaire.
pub fn materiel_d_identite(cle: &asl_cle::CleSecrete) -> (Vec<u8>, Vec<u8>) {
    (
        pem("CERTIFICATE", &asl_cle::certificat_d_identite(cle)),
        pem("PRIVATE KEY", &asl_cle::cle_pkcs8(cle)),
    )
}

/// Le `n-…` qu'on doit trouver au bout d'un annuaire qui tient cette clé.
pub fn identite_de(cle: &asl_cle::CleSecrete) -> asl_id::Identifiant {
    asl_cle::identifiant_de_racine(&cle.publique())
}

/// Le matériel de banc : l'identité attendue, le certificat, la clé.
///
/// **UNE CLÉ PAR NOM, TOUJOURS LA MÊME** : la graine se tire du nom, pour que
/// deux bancs d'un même essai ne se prennent pas l'un pour l'autre, et qu'un
/// essai rejoué retrouve le même `n-…`. Ni autorité ni `openssl` : depuis la
/// fin de la bascule (décision 58, étape 5), un annuaire ne sert que son
/// certificat d'identité, et le banc fait de même.
pub fn materiel(nom: &str) -> (asl_id::Identifiant, Vec<u8>, Vec<u8>) {
    let cle = cle_de_banc(nom);
    let (cert, secrete) = materiel_d_identite(&cle);
    (identite_de(&cle), cert, secrete)
}

/// La clé d'identité du banc de ce nom — celle que [`materiel`] sert : de
/// quoi signer ce qu'un annuaire signe (un jeton, une sonde d'écho).
pub fn cle_de_banc(nom: &str) -> asl_cle::CleSecrete {
    let mut graine = [0_u8; 32];
    // La longueur d'abord, pour que « a » et « aa » ne se confondent pas.
    graine[0] = u8::try_from(nom.len()).unwrap_or(u8::MAX);
    for (place, octet) in graine.iter_mut().skip(1).zip(nom.bytes().cycle()) {
        *place = octet;
    }
    asl_cle::CleSecrete::depuis_entropie(graine)
}

/// Une adresse où plus rien n'écoute.
///
/// **UN PORT FERMÉ, ET NON UN PAIR MUET** : le noyau rend alors un refus tout de
/// suite, ce qui est le cas dont dépendent les essais de bascule — un pair muet
/// coûterait le délai de poignée de main entier.
pub async fn adresse_morte() -> SocketAddr {
    let socket = UdpSocket::bind("127.0.0.1:0").await.expect("une socket");
    let adresse = socket.local_addr().expect("une adresse");
    drop(socket);
    adresse
}

/// La cadence que le banc annonce dans son bail, en secondes.
///
/// **UNE VALEUR QUI NE RESSEMBLE À AUCUN DÉFAUT** : ni dix ni trente, pour qu'un
/// essai qui la retrouve prouve qu'elle a bien voyagé, et non qu'une constante
/// se trouvait là par hasard.
pub const CADENCE_DU_BANC: u16 = 7;

/// Ce que le banc répond à une annonce, encodé comme sur le fil.
pub fn reponse_d_annonce() -> Vec<u8> {
    let service = asl_id::Identifiant::depuis_entropie(asl_id::Genre::Service, [0x2B; 16]);
    let bail = asl_proto::Bail::nouveau(CADENCE_DU_BANC, CADENCE_DU_BANC * 3).expect("un bail");
    let vu_depuis = asl_proto::VuDepuis {
        adresse: core::net::IpAddr::V4(core::net::Ipv4Addr::new(203, 0, 113, 7)),
        port: asl_proto::Port::depuis_u16(49_152).expect("un port"),
    };
    let joignabilite = [asl_proto::Joignabilite {
        point: asl_proto::PointEcoute::nouveau(
            asl_proto::Protocole::Tcp,
            asl_proto::Port::depuis_u16(49_152).expect("un port"),
        ),
        verdict: asl_proto::Verdict::EnCours,
    }];
    let reponse = asl_proto::Reponse::nouvelle(
        service,
        bail,
        vu_depuis,
        asl_proto::VerdictNat::Indetermine,
        &joignabilite,
    )
    .expect("une réponse valide");

    let mut tampon = vec![0_u8; asl_proto::cadrage::MESSAGE_MAX];
    let ecrit = reponse.encoder(&mut tampon).expect("elle s'encode");
    tampon.truncate(ecrit);
    tampon
}

/// Le domaine du banc, « Maison été », que ce compte possède.
pub fn domaine() -> asl_id::Identifiant {
    asl_id::Identifiant::depuis_entropie(asl_id::Genre::Domaine, [0x44; 16])
}

/// Un second domaine qui porte le même alias, chez un autre compte.
pub fn domaine_homonyme() -> asl_id::Identifiant {
    asl_id::Identifiant::depuis_entropie(asl_id::Genre::Domaine, [0x45; 16])
}

/// Un autre compte, qui a rangé sa machine dans le domaine du banc.
pub fn autre_compte() -> asl_id::Identifiant {
    asl_id::Identifiant::depuis_entropie(asl_id::Genre::Utilisateur, [0x56; 16])
}

/// Sa machine.
pub fn machine_d_autrui() -> asl_id::Identifiant {
    asl_id::Identifiant::depuis_entropie(asl_id::Genre::Machine, [0x4F; 16])
}

/// Un domaine de l'autre compte, où ce compte n'a que `voir`.
pub fn domaine_vu() -> asl_id::Identifiant {
    asl_id::Identifiant::depuis_entropie(asl_id::Genre::Domaine, [0x46; 16])
}

/// La machine de l'autre compte rangée dans [`domaine_vu`] : ses services se
/// lisent, sans adresses.
pub fn machine_vue() -> asl_id::Identifiant {
    asl_id::Identifiant::depuis_entropie(asl_id::Genre::Machine, [0x50; 16])
}

/// Une machine de l'autre compte rangée dans aucun domaine qu'on voit.
pub fn machine_hors_de_vos_droits() -> asl_id::Identifiant {
    asl_id::Identifiant::depuis_entropie(asl_id::Genre::Machine, [0x51; 16])
}

/// La liste de services de [`machine`], ou de [`machine_d_autrui`] que le
/// domaine du banc laisse `localiser` : complète, l'annonce entière.
fn services_complets() -> String {
    let annonce = String::from_utf8(reponse_d_annonce()).expect("de l'UTF-8");
    format!(
        r#"[{{"service":"{}","nom":"depot","etat":"annonce","annonce":{annonce}}},{{"service":"{}","nom":"nas","etat":"parti","volontaire":null}}]"#,
        asl_id::Identifiant::depuis_entropie(asl_id::Genre::Service, [0x2B; 16])
            .texte()
            .as_str(),
        asl_id::Identifiant::depuis_entropie(asl_id::Genre::Service, [0x2C; 16])
            .texte()
            .as_str()
    )
}

/// Ce que le faux annuaire rend pour les verbes des domaines — **dans la
/// forme exacte que le serveur 0.40.0 écrit** (`asl_api::domaine`,
/// `asl_api::corps::ServiceRendu`) —, ou rien pour un autre chemin.
///
/// # LES SERVICES D'AUTRUI, SELON LE DROIT SUR LE DOMAINE (0.40.0)
///
/// Le banc ne tient aucun registre : chaque machine d'autrui porte ici le
/// droit que son domaine nous donne. [`machine_d_autrui`], dans le domaine
/// du banc (`localiser`) : la liste complète. [`machine_vue`], dans
/// [`domaine_vu`] (`voir` seul) : la liste sans adresses, `"annonce":{}`.
/// [`machine_hors_de_vos_droits`] — et toute autre — : `[]`.
fn domaines_du_banc(chemin: &[u8]) -> Option<String> {
    let d = domaine().texte();
    let u = proprietaire().texte();
    let m = machine().texte();
    let objet = format!(
        r#"{{"domaine":"{}","proprietaire":"{}","alias":"Maison été","heberge_par":"racines","droits":["administrer","rattacher","voir","localiser"]"#,
        d.as_str(),
        u.as_str()
    );
    let vu = format!(
        r#"{{"domaine":"{}","proprietaire":"{}","heberge_par":"racines","droits":["voir"]"#,
        domaine_vu().texte().as_str(),
        autre_compte().texte().as_str()
    );
    if chemin == b"/v1/domaines" {
        return Some(format!("[{objet}}},{vu}}}]"));
    }
    // L'alias arrive pourcent-encodé ; deux domaines le portent.
    if chemin == b"/v1/domaines?alias=Maison%20%C3%A9t%C3%A9" {
        return Some(format!(
            r#"[{{"domaine":"{}","autorite":"racines"}},{{"domaine":"{}","autorite":"racines"}}]"#,
            d.as_str(),
            domaine_homonyme().texte().as_str()
        ));
    }
    if chemin.starts_with(b"/v1/domaines?alias=") {
        return Some("[]".to_owned());
    }
    if chemin == format!("/v1/domaines/{}", d.as_str()).as_bytes() {
        return Some(format!(
            concat!(
                r#"{},"groupes":[],"machines":[{{"machine":"{}","proprietaire":"{}","nom":"grenier"}},"#,
                r#"{{"machine":"{}","proprietaire":"{}","nom":"cave","alias":"La cave"}}]}}"#
            ),
            objet,
            m.as_str(),
            u.as_str(),
            machine_d_autrui().texte().as_str(),
            autre_compte().texte().as_str()
        ));
    }
    if chemin == format!("/v1/domaines/{}", domaine_vu().texte().as_str()).as_bytes() {
        return Some(format!(
            r#"{},"groupes":[],"machines":[{{"machine":"{}","proprietaire":"{}","nom":"atelier"}}]}}"#,
            vu,
            machine_vue().texte().as_str(),
            autre_compte().texte().as_str()
        ));
    }
    let services_de = |machine: asl_id::Identifiant| {
        format!("/v1/machines/{}/services", machine.texte().as_str())
    };
    // **À MOI, OU `localiser` SUR LE DOMAINE : TOUT.**
    if chemin == services_de(machine()).as_bytes()
        || chemin == services_de(machine_d_autrui()).as_bytes()
    {
        return Some(services_complets());
    }
    // **`voir` SEUL : LA LISTE, SANS ADRESSES.**
    if chemin == services_de(machine_vue()).as_bytes() {
        return Some(format!(
            r#"[{{"service":"{}","nom":"imprimante","etat":"annonce","annonce":{{}}}},{{"service":"{}","nom":"scanner","etat":"parti","volontaire":true}}]"#,
            asl_id::Identifiant::depuis_entropie(asl_id::Genre::Service, [0x2D; 16])
                .texte()
                .as_str(),
            asl_id::Identifiant::depuis_entropie(asl_id::Genre::Service, [0x2E; 16])
                .texte()
                .as_str()
        ));
    }
    // **SANS DROIT : `[]`**, comme le vrai annuaire le rend à qui ne voit
    // pas le domaine de la machine.
    if chemin.starts_with(b"/v1/machines/") && chemin.ends_with(b"/services") {
        return Some("[]".to_owned());
    }
    None
}

// ── L'écho : un banc à plusieurs connexions, et un annuaire qui s'en souvient ─

/// Lève un annuaire de banc qui tient **plusieurs connexions à la fois** —
/// une par pair —, chacune avec sa copie du service.
///
/// # POURQUOI UN SECOND BANC
///
/// [`lever`] n'en tient qu'une, ce qui suffit à tout ce qui précède. L'écho
/// en demande deux en même temps : `asl echo` tient son bail, et `asl ping`
/// ouvre la sienne pour résoudre l'écho et demander un jeton. Le service est
/// CLONÉ par connexion ; ce qu'elles partagent, il le porte derrière un
/// `Arc` (voir [`AnnuaireDEcho`]).
///
/// Les délais de chaque connexion échoient à chaque réveil, et ce qu'ils
/// produisent part — un keepalive, une retransmission —, faute de quoi un
/// bail tenu une minute mourrait du silence du banc.
pub async fn lever_a_plusieurs<S>(
    chaine: Vec<u8>,
    cle: Vec<u8>,
    service: S,
) -> (SocketAddr, tokio::task::JoinHandle<()>)
where
    S: ams_h3::Service + Clone + Send + 'static,
{
    let (adresse, tache, _) = lever_a_plusieurs_qui_pousse(chaine, cle, service).await;
    (adresse, tache)
}

/// Le même, avec de quoi **pousser un verdict** quand l'essai le décide — à
/// chaque connexion qui tient le flux des poussées (`GET /v1/poussees`),
/// c'est-à-dire à l'écho, et à lui seul.
pub async fn lever_a_plusieurs_qui_pousse<S>(
    chaine: Vec<u8>,
    cle: Vec<u8>,
    service: S,
) -> (
    SocketAddr,
    tokio::task::JoinHandle<()>,
    tokio::sync::mpsc::UnboundedSender<Vec<u8>>,
)
where
    S: ams_h3::Service + Clone + Send + 'static,
{
    lever_a_plusieurs_qui_pousse_sur("127.0.0.1:0", chaine, cle, service).await
}

/// Le même, **à l'écoute de `ecoute`** — `[::1]:0` pour un banc IPv6 : deux
/// bancs de la même identité, un par famille, font un annuaire joignable en
/// IPv6 et en IPv4, comme une racine.
pub async fn lever_a_plusieurs_qui_pousse_sur<S>(
    ecoute: &str,
    chaine: Vec<u8>,
    cle: Vec<u8>,
    service: S,
) -> (
    SocketAddr,
    tokio::task::JoinHandle<()>,
    tokio::sync::mpsc::UnboundedSender<Vec<u8>>,
)
where
    S: ams_h3::Service + Clone + Send + 'static,
{
    let (voie, mut a_pousser) = tokio::sync::mpsc::unbounded_channel::<Vec<u8>>();
    let socket = UdpSocket::bind(ecoute).await.expect("une socket");
    let adresse = socket.local_addr().expect("une adresse");

    let tache = tokio::spawn(async move {
        let mut config = ams_tls::quic_server_config(&chaine, &cle).expect("la paire est bonne");
        config.alpn_protocols = ams_tls::alpn_h3();
        let config = Arc::new(config);

        let mut connexions: Vec<(SocketAddr, ams_quic_tls::Connection, ams_h3::Http3, S)> =
            Vec::new();
        let mut recu = vec![0_u8; 1_500];
        let mut place = vec![0_u8; 1_500];
        let mut rang: u8 = 0;

        loop {
            let attente = tokio::time::Duration::from_millis(50);
            let arrivee = tokio::time::timeout(attente, socket.recv_from(&mut recu)).await;
            if let Ok(Ok((lus, pair))) = arrivee {
                let mut datagramme = recu.get(..lus).unwrap_or_default().to_vec();
                // **UN INITIAL D'UN PAIR DÉJÀ ÉTABLI EST UNE CONNEXION
                // NEUVE** : l'écho rouvre depuis la même socket, donc la même
                // adresse, et l'ancienne connexion n'a pas fini de s'éteindre.
                // Un client n'envoie plus d'Initial une fois la poignée de
                // main faite.
                let initial = ams_quic::Incoming::read(&datagramme, 0).is_ok_and(|entrant| {
                    entrant.kind()
                        == Some(ams_quic::PacketKind::Long(
                            ams_proto_quic::LongKind::Initial,
                        ))
                });
                if initial {
                    connexions.retain(|(qui, quic, ..)| *qui != pair || !quic.is_established());
                }
                if !connexions.iter().any(|(qui, ..)| *qui == pair) {
                    let Ok(entrant) = ams_quic::Incoming::read(&datagramme, 0) else {
                        continue;
                    };
                    rang = rang.wrapping_add(1);
                    let local = ams_proto_quic::ConnectionId::new(&[rang; 8])
                        .expect("un identifiant qui tient");
                    let Ok(neuve) = ams_quic_tls::Connection::accept(
                        Arc::clone(&config),
                        &entrant,
                        local,
                        entrant.source(),
                        ams_quic_tls::INACTIVITE_US,
                        maintenant(),
                    ) else {
                        continue;
                    };
                    connexions.push((pair, neuve, ams_h3::Http3::new(), service.clone()));
                    let Some((_, quic, ..)) = connexions.last_mut() else {
                        continue;
                    };
                    let _ = quic.on_datagram(&mut datagramme, maintenant());
                } else if let Some((_, quic, ..)) =
                    connexions.iter_mut().find(|(qui, ..)| *qui == pair)
                {
                    let _ = quic.on_datagram(&mut datagramme, maintenant());
                }
                if let Some((_, quic, h3, sien)) =
                    connexions.iter_mut().find(|(qui, ..)| *qui == pair)
                {
                    if quic.is_established() {
                        let mut pont = asl_client_tokio::Pont(quic);
                        let _ = h3.on_established(&mut pont);
                    }
                    let vivants: Vec<StreamId> = quic.streams_alive().collect();
                    for flux in vivants {
                        let mut pont = asl_client_tokio::Pont(quic);
                        let _ = h3.on_readable(&mut pont, sien, flux);
                    }
                }
            } else {
                for (_, quic, ..) in &mut connexions {
                    quic.on_timeout(maintenant());
                }
            }
            // **ON NE VIDE LA VOIE QUE SI QUELQU'UN TIENT LE FLUX** — sans
            // quoi la poussée serait consommée et jetée avant que l'écho l'ait
            // demandé.
            if connexions
                .iter()
                .any(|(_, _, h3, _)| !h3.tenus().is_empty())
            {
                while let Ok(octets) = a_pousser.try_recv() {
                    for (_, quic, h3, _) in &mut connexions {
                        let tenus: Vec<StreamId> = h3.tenus().to_vec();
                        for flux in tenus {
                            let mut pont = asl_client_tokio::Pont(quic);
                            let _ = h3.pousser(&mut pont, flux, &octets);
                        }
                    }
                }
            }
            for (pair, quic, ..) in &mut connexions {
                loop {
                    match quic.poll_transmit(&mut place, maintenant()) {
                        Ok(0) | Err(_) => break,
                        Ok(ecrit) => {
                            let _ = socket
                                .send_to(place.get(..ecrit).unwrap_or_default(), *pair)
                                .await;
                        }
                    }
                }
            }
            connexions.retain(|(_, quic, ..)| !quic.is_closed());
        }
    });
    (adresse, tache, voie)
}

/// Ce qu'un [`AnnuaireDEcho`] sait, partagé entre ses connexions.
#[derive(Debug, Default)]
pub struct EtatDEcho {
    /// Le port de l'écho, appris de son annonce `asl-echo`.
    pub port: Option<u16>,
    /// Les jetons délivrés.
    pub jetons: u32,
    /// Chaque annonce reçue, telle quelle — `passerelle` comprise.
    pub annonces: Vec<String>,
    /// Pour chaque annonce, le `vu_depuis` que le banc qui l'a reçue a rendu
    /// — sa famille dit celle du bail.
    pub vus: Vec<core::net::IpAddr>,
}

/// Un annuaire qui connaît l'écho d'UNE machine, et délivre des jetons pour
/// la sonder — **dans la forme exacte que le serveur 0.42.0 écrit**
/// (`asl_api::echo`, `asl_echo::Jeton`).
///
/// # CE QU'IL FEINT, ET CE QU'IL NE FEINT PAS
///
/// Il ne vérifie rien — ni preuve, ni droit : c'est l'essai qui dit qui a le
/// droit ([`AnnuaireDEcho::sans_droit`]). **Le jeton, lui, est un vrai
/// jeton**, signé par la clé d'identité du banc et lié aux clés de l'écho et
/// du sondeur : c'est lui que l'écho croit ou refuse, et c'est ce qu'on
/// éprouve.
#[derive(Clone)]
pub struct AnnuaireDEcho {
    /// La clé d'identité du banc — celle qui signe les jetons.
    pub cle: Arc<asl_cle::CleSecrete>,
    /// La machine de l'écho, et sa clé.
    pub echo: (asl_id::Identifiant, asl_cle::ClePublique),
    /// La machine qui sonde, et sa clé — celle que la connexion aurait prouvée.
    pub sondeur: (asl_id::Identifiant, asl_cle::ClePublique),
    /// Le compte des deux.
    pub compte: asl_id::Identifiant,
    /// Les machines pour qui le jeton est refusé (`404`, C9).
    pub sans_droit: Vec<asl_id::Identifiant>,
    /// Ce que les connexions partagent.
    pub etat: Arc<std::sync::Mutex<EtatDEcho>>,
    /// La version que `GET /v1/version` rend — `None` : la route n'existe
    /// pas (`404`). **À 0.44.0 ou plus, le banc accepte `passerelle`** dans
    /// l'annonce de l'écho ; avant, il la refuse (`400`), comme le décodeur
    /// d'un annuaire d'avant refuse tout champ inconnu.
    pub version: Option<&'static str>,
    /// L'adresse que la réponse d'annonce dit dans `vu_depuis` — `None` : la
    /// boucle locale, `127.0.0.1`. Un banc feint l'adresse qu'un vrai
    /// annuaire observerait derrière une box : c'est elle que la passerelle
    /// de l'écho compare à l'adresse externe de la box.
    pub vu: Option<core::net::IpAddr>,
}

impl AnnuaireDEcho {
    /// Le `vu_depuis` que ce banc rend.
    fn vu_depuis(&self) -> core::net::IpAddr {
        self.vu
            .unwrap_or(core::net::IpAddr::V4(core::net::Ipv4Addr::LOCALHOST))
    }

    fn repondre<'o>(sortie: &'o mut [u8], code: StatusCode, corps: &[u8]) -> ams_h3::Reponse<'o> {
        let place = sortie.get_mut(..corps.len()).unwrap_or_default();
        place.copy_from_slice(corps.get(..place.len()).unwrap_or_default());
        ams_h3::Reponse::new(code, place)
    }

    /// La réponse d'annonce de l'écho : un point `udp:<port>`, vu depuis
    /// `vu`, et pas encore sondé — **`en_cours`**, parce qu'un `asl-proto`
    /// d'avant la sonde par l'écho refuse un verdict mesuré sur UDP.
    fn reponse_d_echo(port: u16, vu: core::net::IpAddr) -> Vec<u8> {
        let service = asl_id::Identifiant::depuis_entropie(asl_id::Genre::Service, [0x3E; 16]);
        let bail = asl_proto::Bail::nouveau(CADENCE_DU_BANC, CADENCE_DU_BANC * 3).expect("un bail");
        let port = asl_proto::Port::depuis_u16(port).expect("un port");
        let vu_depuis = asl_proto::VuDepuis { adresse: vu, port };
        let joignabilite = [asl_proto::Joignabilite {
            point: asl_proto::PointEcoute::nouveau(asl_proto::Protocole::Udp, port),
            verdict: asl_proto::Verdict::EnCours,
        }];
        let reponse = asl_proto::Reponse::nouvelle(
            service,
            bail,
            vu_depuis,
            asl_proto::VerdictNat::Non,
            &joignabilite,
        )
        .expect("une réponse valide");
        let mut tampon = vec![0_u8; asl_proto::cadrage::MESSAGE_MAX];
        let ecrit = reponse.encoder(&mut tampon).expect("elle s'encode");
        tampon.truncate(ecrit);
        tampon
    }
}

impl ams_h3::Service for AnnuaireDEcho {
    fn serve<'o>(
        &mut self,
        tete: &ams_proto_http::RequestHead<'_>,
        corps: &[u8],
        sortie: &'o mut [u8],
    ) -> ams_h3::Reponse<'o> {
        let chemin = tete.path();
        let (echo, cle_echo) = self.echo;
        let (sondeur, cle_sondeur) = self.sondeur;
        match (tete.method(), chemin) {
            (Method::Get, b"/v1/poussees") => ams_h3::Reponse::new(StatusCode::OK, &[]).tenue(),
            (Method::Get, b"/v1/defi") => {
                Self::repondre(sortie, StatusCode::OK, &[0x5A; asl_cle::DEFI_OCTETS])
            }
            (Method::Post, b"/v1/defi") => ams_h3::Reponse::new(StatusCode::NO_CONTENT, &[]),
            (Method::Get, b"/v1/moi") => {
                let corps = format!(
                    r#"{{"machine":"{}","proprietaire":"{}"}}"#,
                    sondeur.texte().as_str(),
                    self.compte.texte().as_str()
                );
                Self::repondre(sortie, StatusCode::OK, corps.as_bytes())
            }
            (Method::Get, b"/v1/domaines") => Self::repondre(sortie, StatusCode::OK, b"[]"),
            // **L'ANNONCE DE L'ÉCHO** : on en retient le port, et l'on rend
            // un bail comme l'annuaire.
            (Method::Get, b"/v1/version") => match self.version {
                Some(version) => {
                    let corps = format!(r#"{{"version":"{version}","posture":"optional"}}"#);
                    Self::repondre(sortie, StatusCode::OK, corps.as_bytes())
                }
                None => ams_h3::Reponse::new(StatusCode::NOT_FOUND, &[]),
            },
            (Method::Post, b"/v1/annonce") => {
                if let Ok(mut etat) = self.etat.lock() {
                    etat.annonces
                        .push(String::from_utf8_lossy(corps).into_owned());
                    etat.vus.push(self.vu_depuis());
                }
                // **`passerelle` (serveur 0.44.0)** : l'`asl-proto` épinglé la
                // lit ; le banc ne l'accepte que s'il se dit assez récent — un
                // annuaire d'avant refuse tout champ inconnu.
                let marque: &[u8] = b"\"passerelle\":";
                let porte_passerelle = corps.windows(marque.len()).any(|f| f == marque);
                let connait = self.version.is_some_and(|version| {
                    let mut morceaux = version.split('.').map(|m| m.parse::<u64>().unwrap_or(0));
                    (morceaux.next().unwrap_or(0), morceaux.next().unwrap_or(0)) >= (0, 44)
                });
                if porte_passerelle && !connait {
                    return ams_h3::Reponse::new(StatusCode::BAD_REQUEST, &[]);
                }
                let mut tampons = asl_proto::cadrage::Tampons::nouveaux();
                let Ok(annonce) = asl_proto::Annonce::decoder(corps, &mut tampons) else {
                    return ams_h3::Reponse::new(StatusCode::BAD_REQUEST, &[]);
                };
                let Some(point) = annonce
                    .points
                    .iter()
                    .find(|point| point.protocole == asl_proto::Protocole::Udp)
                else {
                    return ams_h3::Reponse::new(StatusCode::BAD_REQUEST, &[]);
                };
                let port = point.port.valeur();
                if let Ok(mut etat) = self.etat.lock() {
                    etat.port = Some(port);
                }
                Self::repondre(
                    sortie,
                    StatusCode::OK,
                    &Self::reponse_d_echo(port, self.vu_depuis()),
                )
            }
            (Method::Post, b"/v1/echo/jetons") => {
                let Ok(demande) = asl_api::echo::DemandeDeJeton::decoder(corps) else {
                    return ams_h3::Reponse::new(StatusCode::BAD_REQUEST, &[]);
                };
                let annonce = self.etat.lock().ok().and_then(|etat| etat.port).is_some();
                // **LE MÊME `404` POUR LES TROIS** (C9) : pas cette machine,
                // pas d'écho annoncé, pas le droit.
                if demande.machine != echo || !annonce || self.sans_droit.contains(&demande.machine)
                {
                    return ams_h3::Reponse::new(StatusCode::NOT_FOUND, &[]);
                }
                let maintenant_ms = maintenant() / 1_000;
                let jeton = asl_client::echo::Jeton::emettre(
                    &self.cle,
                    echo,
                    cle_echo,
                    sondeur,
                    cle_sondeur,
                    maintenant_ms,
                )
                .expect("les bons genres");
                if let Ok(mut etat) = self.etat.lock() {
                    etat.jetons = etat.jetons.saturating_add(1);
                }
                let mut texte = [0_u8; asl_api::echo::JETON_RENDU_MAX];
                let ecrit = asl_api::echo::JetonRendu { jeton }
                    .encoder(&mut texte)
                    .expect("il tient");
                Self::repondre(
                    sortie,
                    StatusCode::OK,
                    texte.get(..ecrit).unwrap_or_default(),
                )
            }
            (Method::Get, _) => {
                let a_moi = format!("/v1/utilisateurs/{}/machines", self.compte.texte().as_str());
                let ou_echo = format!("/v1/ou/{}/asl-echo", echo.texte().as_str());
                if chemin == a_moi.as_bytes() {
                    let corps = format!(
                        r#"[{{"machine":"{}","nom":"grenier"}},{{"machine":"{}","nom":"carbon"}}]"#,
                        echo.texte().as_str(),
                        sondeur.texte().as_str()
                    );
                    return Self::repondre(sortie, StatusCode::OK, corps.as_bytes());
                }
                let port = self.etat.lock().ok().and_then(|etat| etat.port);
                match port {
                    Some(port)
                        if chemin == ou_echo.as_bytes() && !self.sans_droit.contains(&echo) =>
                    {
                        Self::repondre(
                            sortie,
                            StatusCode::OK,
                            &Self::reponse_d_echo(port, self.vu_depuis()),
                        )
                    }
                    _ => ams_h3::Reponse::new(StatusCode::NOT_FOUND, &[]),
                }
            }
            _ => ams_h3::Reponse::new(StatusCode::NOT_FOUND, &[]),
        }
    }
}
