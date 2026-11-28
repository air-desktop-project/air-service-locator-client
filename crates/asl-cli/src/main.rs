//! `asl` — faire à la main ce que la bibliothèque fait dans un programme.
//!
//! # À QUOI IL SERT VRAIMENT
//!
//! Pas à remplacer la bibliothèque : à **diagnostiquer**. Quand un daemon ne
//! s'annonce pas, la question est de savoir si le tort est au daemon, au réseau
//! ou à l'annuaire — et un utilitaire qui refait le même chemin, seul, tranche
//! en une commande.
//!
//! Il emprunte exactement le même chemin qu'un daemon : la même `asl-client`,
//! le même transport, la même tournée d'annuaires. **C'est ce qui rend sa
//! réponse comparable** ; un outil qui parlerait autrement ne prouverait rien de
//! ce que le daemon vit.
//!
//! # LE BINAIRE S'APPELLE `asl`, ET LA CRATE `asl-cli`
//!
//! Ce que l'on tape est `asl`. Le nom de la crate porte le suffixe parce qu'il
//! doit être unique dans un registre, ce dont la ligne de commande n'a que
//! faire. `[[bin]] name = "asl"` sépare les deux.
//!
//! # LES CODES DE SORTIE SONT UNE INTERFACE
//!
//! Un outil de diagnostic finit dans un script, et un script ne lit pas du
//! français. Chaque issue a donc son code, et il est stable :
//!
//! | Code | Ce qu'il dit |
//! |---|---|
//! | `0` | Ce qui a été demandé a abouti. |
//! | `1` | Ce qui a été tapé ne se lit pas. |
//! | `2` | La configuration ne tient pas : pas d'annuaire, pas de racine, une identité illisible. |
//! | `3` | **L'annuaire a compris, et il a dit non.** |
//! | `4` | Personne n'a répondu. |
//!
//! **`3` et `4` sont la distinction qui compte** : un droit manquant et un câble
//! débranché se corrigent à des endroits opposés, et un outil qui les rendrait
//! sous le même code enverrait chercher au mauvais.
//!
//! **`asl ping` lit `1` et `2` autrement**, comme `protocole.md` §3 quater
//! l'écrit : `1` — pas de réponse d'ici ; `2` — quelqu'un d'autre répond à
//! cette adresse, ou une réponse illisible. `3` et `4` y gardent leur sens :
//! introuvable (pas d'écho annoncé, ou pas le droit — C9), annuaire injoignable.

#![forbid(unsafe_code)]

use std::process::ExitCode;

mod arguments;
mod commandes;
mod domaines;
mod echo;
mod etat;
mod muet;
mod passerelle;
mod ping;
mod rendu;

use arguments::{Commande, Invocation};

/// Ce qui a empêché la commande d'aboutir.
#[derive(Debug)]
pub enum Issue {
    /// Ce qui a été tapé ne se lit pas.
    Usage(String),
    /// La configuration ne tient pas.
    Configuration(String),
    /// L'annuaire a compris, et il a dit non.
    Refuse(u16),
    /// Le code d'enrôlement a été refusé par les DEUX racines.
    ///
    /// **Il a sa variante à lui**, et non un `Refuse(403)`, parce que c'est la
    /// seule issue que `replication.md` §6 nomme : après la seconde tentative,
    /// le refus n'est plus « peut-être pas encore arrivé », il est définitif.
    CodeInconnu,
    /// L'annuaire a dit non, ou n'a rien trouvé — et l'on sait dire pourquoi
    /// mieux qu'un code nu : un alias que personne ne porte, une machine sans
    /// la capacité `lecture`, un domaine hors de vos droits.
    RefusDit(String),
    /// Personne n'a répondu.
    Injoignable(String),
    /// `asl ping` : aucun candidat n'a répondu, d'ici.
    PasDeReponse(String),
    /// `asl ping` : une réponse bien formée, signée d'une AUTRE clé —
    /// quelqu'un d'autre répond à cette adresse.
    AutreCle(String),
    /// `asl ping` : une réponse qui ne se lit pas.
    ReponseIllisible(String),
}

/// Ce que rend une commande.
pub type Sortie = Result<(), Issue>;

impl Issue {
    /// Le code de sortie qui lui correspond.
    const fn code(&self) -> u8 {
        match self {
            Self::Usage(_) | Self::PasDeReponse(_) => 1,
            Self::Configuration(_) | Self::AutreCle(_) | Self::ReponseIllisible(_) => 2,
            Self::Refuse(_) | Self::CodeInconnu | Self::RefusDit(_) => 3,
            Self::Injoignable(_) => 4,
        }
    }

    /// Ce qu'on en dit sur `stderr`.
    pub(crate) fn dire(&self) -> String {
        match self {
            Self::Usage(quoi)
            | Self::Configuration(quoi)
            | Self::Injoignable(quoi)
            | Self::RefusDit(quoi)
            | Self::PasDeReponse(quoi)
            | Self::AutreCle(quoi)
            | Self::ReponseIllisible(quoi) => quoi.clone(),
            // **CHAQUE CODE EST TRADUIT**, parce qu'un nombre nu envoie chercher
            // dans une spécification que personne n'a sous la main.
            Self::Refuse(401) => "401 — la clé de cette machine n'a pas été acceptée.\n\
                 Elle n'est pas liée, ou elle a été révoquée : asl enroll <code>"
                .to_owned(),
            Self::Refuse(403) => "403 — cette machine n'a pas le droit de faire cela.".to_owned(),
            // **LES DEUX RACINES ONT DIT NON**, et l'annuaire ne distingue pas
            // un code inconnu d'un code périmé (`protocole.md` §2.0) : un code
            // consommé est SUPPRIMÉ, pas marqué. On ne peut donc pas en dire
            // plus que les trois causes possibles.
            Self::CodeInconnu => "code inconnu — les deux racines l'ont refusé.\n\
                 Il est faux, il a expiré, ou il a déjà servi : l'annuaire ne les\n\
                 distingue pas. Demandez-en un autre à l'application."
                .to_owned(),
            // **`404` VEUT DIRE DEUX CHOSES, ET L'ANNUAIRE REFUSE DE LES
            // DISTINGUER** (C10) : « ce service n'existe pas » et « il existe et
            // vous n'y avez pas droit » rendent le même code, exprès — un `403`
            // dirait à qui essaie que la cible existe.
            Self::Refuse(404) => {
                "404 — introuvable, parti, ou hors de ce à quoi vous avez droit.\n\
                 L'annuaire ne fait pas la différence : la faire révélerait\n\
                 l'existence de ce qu'on ne vous laisse pas voir."
                    .to_owned()
            }
            Self::Refuse(501) => {
                "501 — cette route existe dans les spécifications, et pas encore\n\
                 dans le serveur."
                    .to_owned()
            }
            Self::Refuse(code) => format!("l'annuaire a répondu {code}."),
        }
    }
}

/// Ce que `asl --version` imprime : `asl 0.2.0 (4726464)`.
///
/// La version est celle du workspace, en lockstep (`Cargo.toml`) ; le commit
/// vient de `build.rs`, et manque quand le binaire n'a pas été construit dans
/// un dépôt — on l'omet alors plutôt que d'écrire « inconnu », qui aurait
/// l'air d'une valeur. Un `+` derrière le commit dit que l'arbre était modifié.
fn version() -> String {
    let commit = env!("ASL_COMMIT");
    if commit.is_empty() {
        format!("asl {}", env!("CARGO_PKG_VERSION"))
    } else {
        format!("asl {} ({commit})", env!("CARGO_PKG_VERSION"))
    }
}

/// L'aide, telle qu'elle s'affiche.
fn aide() {
    println!(
        "asl — announce, resolve and diagnose a service, by hand.

USAGE
    asl [options] <command> [arguments]

COMMANDS
    enroll <code>                     Bind a fresh key to this machine.
                                      The key is generated HERE; the code is
                                      single-use and opens this operation only.

    announce <service> <proto:port>...
                                      Announce a service and HOLD the announcement.
                                      It does not return: the connection IS the
                                      lease. Ctrl-C withdraws it cleanly.

    where <machine> <service>         Ask where to reach this service, and list
                                      the candidates in the order a client would
                                      try them.

    where <service>                   Every instance of this name your account
                                      may see — yours, and those granted to you.

    where <n-…> asl-directory         Where to reach this local directory, named
                                      by its holder's n-…: each member's address
                                      with the identity to expect there. The
                                      `voir` right alone: that it exists and
                                      is alive, without any address.


    machines [u-…]                    The machines of this user your account may
                                      see: yours if it is you, else what they
                                      granted you. Without argument: yours.

    enrolled [u-…]                    The devices enrolled on this machine's
                                      account, revoked ones marked. A user may
                                      be named only to confirm it is this one:
                                      a device never leaves its account.

    domains                           The domains your account may see: yours,
                                      and those where one of your groups holds
                                      a right — each with its alias, where it
                                      is hosted, your rights, and the root
                                      domain named as such. Needs the `lecture`
                                      capability on this machine.

    domain <d-…|alias> [--where]      One domain: its alias, owner, host, your
                                      rights, and every machine filed in it —
                                      with the services of each: yours, and,
                                      with `voir` on the domain, those of
                                      other accounts' machines too, without
                                      their addresses. An alias is
                                      case-sensitive; one borne by several
                                      domains is refused, listing them.
                                      --where also resolves each service
                                      listed, as `asl where` would: on your
                                      machines, and on every machine of the
                                      domain with `localiser`.

    replication                       The state of the link between the two
                                      root directories. Reaches BOTH — one
                                      alone concludes nothing — and says, for
                                      each, whether it has applied everything
                                      the other wrote.

    echo [--no-upnp] [--verbose]      Answer for this machine. Takes a UDP port
         [--bind <address>]
                                      at random in 6631-6639 (the next one if it
                                      is taken; none free is a configuration
                                      error), announces `asl-echo` on it (one udp
                                      point)
                                      and HOLDS the lease on that same socket, so
                                      a NAT mapping stays open. Answers signed
                                      probes only — from the directory holding
                                      the lease or an embedded root, or from
                                      `asl ping` with a root's token bound to both
                                      keys; anything else gets silence. At most 5
                                      answers a second per source (a /64 in IPv6),
                                      10 ahead, 50 a second in all; a probe seen
                                      once is never answered twice. Refuses to run
                                      as root. Does not return: Ctrl-C or SIGTERM
                                      closes the lease cleanly.
                                      Open the range once in the firewall:
                                        nft: udp dport 6631-6639 accept
                                        ufw allow proto udp from any to any port 6631:6639
                                      As a service (Linux, the package ships the
                                      user unit, disabled):
                                        systemctl --user enable --now asl-echo
                                      on a server with no login session, once:
                                        loginctl enable-linger <account>
                                      UPnP, on by default: asks the home
                                      gateway (SSDP on the local link only,
                                      literal addresses only) to forward THIS
                                      udp port and no other — 1 h lease renewed
                                      every 30 min, removed on stop, and after
                                      a crash on the next start; an IPv6
                                      pinhole too if the gateway offers one.
                                      The forwarded port is announced
                                      (`passerelle`) only to a directory
                                      >= 0.44.0, and only if the gateway's
                                      external address is the one the
                                      directory sees (else: double NAT, said).
                                      --no-upnp or ASL_ECHO_UPNP=0 turns it
                                      off; --verbose also says what it keeps
                                      quiet (no IPv6 pinhole, a skipped reply).
                                      ASL_ECHO_SSDP=<ip:port>[,…] asks those
                                      gateways directly instead of multicast.
                                      Binds to the machine's STABLE IPv6
                                      address when the system tells which one
                                      is (Linux, macOS): a temporary address
                                      is gone tomorrow, and a rule written by
                                      hand in the gateway dies with it. It
                                      says which address it took, or why it
                                      could not. --bind <address> names one
                                      instead — an IPv6 that must be global,
                                      or an IPv4 (private is the usual case
                                      behind a gateway); it wins over the
                                      automatic choice, and the lease then
                                      stays in that family (no IPv4 switch).

    ping <m-…|name|alias>             Prove, from here, that a machine answers and
                                      that it is really it. Resolves its asl-echo,
                                      asks the root for a token, probes each
                                      candidate (IPv6 first, 3 sends, 1 s each)
                                      and checks the signed answer against the key
                                      the root vouches for. A name or an alias is
                                      looked up among the machines your account
                                      sees; several matches are listed, none is
                                      chosen. Says where the probe left from, and
                                      how the echo saw it. Needs `lecture` here
                                      and `localiser` on the target.

    roots                             The list of root directories, asked of a
                                      root and CHECKED: every key must yield
                                      its n-… identifier, or the whole list is
                                      refused. Refreshes the roots cache, and
                                      shows where each locator comes from.

    identity                          Who this machine is and whom it acts for,
                                      without connecting.

    diagnose                          What is known about the directory, and
                                      what is not.

OPTIONS
    --directory <host:port>=<n-…>
                             Repeatable. The directory must present THAT
                             identity's key — no authority, no name; `asl
                             roots` gives the roots' own. A name resolving to
                             several addresses yields them all; IPv6 is tried
                             first. Default: ASL_DIRECTORY, comma-separated;
                             else the two root directories embedded in this
                             binary, by their addresses and keys — no DNS —,
                             with the locators learned from GET /v1/racines
                             tried first (the `racines` file next to the
                             identity, re-read once a day).
    --state <dir>            Where this machine's identity lives, with the
                             roots cache next to it. Taken as is, with no
                             fallback — and so is ASL_STATE, which comes next.
                             Default: $XDG_CONFIG_HOME/asl, else ~/.config/asl.
                             On macOS, before those, the first that holds an
                             identity of: the Service Locator app's group
                             container (~/Library/Group Containers/
                             SB7H9B6TY8.org.airdesktop.servicelocator/Library/
                             Application Support/asl), then the app's former
                             container (with a warning: launch the app to
                             migrate it). With no identity anywhere, `enroll`
                             writes to the group container if the app is
                             installed. Differing identities in two places
                             are reported on stderr, at every command.
                             The asl shipped inside the macOS app is
                             sandboxed: --state and ASL_STATE can only name
                             folders it may reach — its own container or the
                             group container.
    --name <name>            The name sent as `:authority`, when it differs
                             from the host. It proves nothing.
    --help                   This.
    --version                Version and commit, then exit.

    ASL_TIMEOUT              Seconds to wait for a connection (default 20).
                             `announce` never gives up; the bound is yours.

    Options come BEFORE the command.

EXIT CODES
    0 done   1 usage   2 configuration   3 refused by the directory   4 unreachable
    ping: 0 reachable from here, proof checked   1 no answer from here
          2 someone else answers there, or an unreadable answer
          3 not found: no echo announced, or no right to locate it
          4 directory unreachable

EXAMPLES
    asl enroll 4K9M2-P7R1T
    asl --directory '[2001:db8::1]:6630=n-0PWT8HZD80QMSPPDZ5CQXXYHQC' diagnose
    asl announce depot tcp:8080 udp:9000
    asl where m-7F3A9C2E5B1D4068ABCDEFGHJK depot
    asl where depot
    asl where n-7MSV5RPCXBZH25PQM4ZPE5X87P asl-directory
    asl machines u-5884A5EE7THEKHBQ3BT0VPGJKN
    asl machines
    asl enrolled
    asl domains
    asl domain 'Maison' --where
    asl domain d-7Q2H4K9M2P7R1T8X3V5W6Y0Z1A
    asl replication
    asl echo
    asl echo --no-upnp
    asl echo --bind 2a01:cb19:d27:2f00:144b:b441:5901:6706
    asl ping grenier
    asl ping m-7F3A9C2E5B1D4068ABCDEFGHJK"
    );
}

fn main() -> ExitCode {
    let invocation = match arguments::analyser(std::env::args().skip(1)) {
        Ok(lue) => lue,
        Err(quoi) => {
            eprintln!("asl : {quoi}");
            eprintln!("      `asl help` montre ce qui se tape.");
            return ExitCode::from(1);
        }
    };

    if matches!(invocation.commande, Commande::Aide) {
        aide();
        return ExitCode::SUCCESS;
    }
    if matches!(invocation.commande, Commande::Version) {
        println!("{}", version());
        return ExitCode::SUCCESS;
    }

    // **UN ORDONNANCEUR À UN SEUL FIL SUFFIT.** Cet utilitaire tient UNE
    // connexion ; un ordonnanceur multi-fils lui ferait porter des fils de
    // travail qu'il n'emploierait jamais.
    let moteur = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(moteur) => moteur,
        Err(quoi) => {
            eprintln!("asl : l'ordonnanceur ne se monte pas : {quoi}");
            return ExitCode::from(2);
        }
    };

    match moteur.block_on(conduire(&invocation)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(quoi) => {
            eprintln!();
            eprintln!("asl : {}", quoi.dire());
            ExitCode::from(quoi.code())
        }
    }
}

/// Mène la commande, une fois l'ordonnanceur monté.
async fn conduire(invocation: &Invocation) -> Sortie {
    // **CE QUI CLOCHE DANS L'ÉTAT SE DIT À CHAQUE COMMANDE**, sur la sortie
    // d'erreur, une ligne chacun : l'ancien conteneur de l'application encore
    // lu, deux identités de machine qui se contredisent (décision 93). Une
    // fois ne suffirait pas — c'est précisément ce qu'on oublie.
    let etat = etat::chercher(invocation.etat.as_deref());
    for avertissement in &etat.avertissements {
        eprintln!("asl : {avertissement}");
    }
    let dossier = etat.dossier.clone();

    match &invocation.commande {
        // Déjà traitée avant l'ordonnanceur : `asl --help` doit répondre même
        // quand rien ne se monte.
        Commande::Aide | Commande::Version => Ok(()),
        Commande::Diagnostic => commandes::diagnostic(invocation, &etat).await,
        Commande::Enrole { code } => commandes::enrole(invocation, &dossier, code).await,
        Commande::Annonce { service, points } => {
            let identite = identite(&dossier)?;
            commandes::annonce(invocation, &identite, service, points).await
        }
        Commande::Ou { machine, service } => {
            let identite = identite(&dossier)?;
            commandes::ou(invocation, &identite, *machine, service).await
        }
        Commande::OuAnnuaire { annuaire } => {
            let identite = identite(&dossier)?;
            commandes::ou_annuaire(invocation, &identite, *annuaire).await
        }
        Commande::Machines { compte } => {
            let identite = identite(&dossier)?;
            commandes::machines(invocation, &identite, *compte).await
        }
        // Elle lit la fiche entière elle-même : le compte qu'elle porte est
        // ce qui permet de refuser un compte étranger avant de rien joindre.
        Commande::Enroles { compte } => commandes::enroles(invocation, &dossier, *compte).await,
        Commande::Domaines => {
            let identite = identite(&dossier)?;
            commandes::domaines(invocation, &identite).await
        }
        Commande::Domaine { cible, ou } => {
            let identite = identite(&dossier)?;
            commandes::domaine(invocation, &identite, cible, *ou).await
        }
        Commande::Replication => {
            let identite = identite(&dossier)?;
            commandes::replication(invocation, &identite).await
        }
        Commande::Echo {
            upnp,
            bavard,
            liaison,
        } => {
            let identite = identite(&dossier)?;
            let options = echo::OptionsEcho {
                upnp: *upnp,
                bavard: *bavard,
                liaison: *liaison,
            };
            echo::echo(invocation, &identite, &dossier, options).await
        }
        Commande::Ping { cible } => {
            let identite = identite(&dossier)?;
            ping::ping(invocation, &identite, cible).await
        }
        // Sans identité : `GET /v1/racines` n'exige rien.
        Commande::Racines => commandes::racines_apprises(invocation).await,
        // Hors ligne : rien à joindre.
        Commande::Identite => commandes::identite(&etat),
    }
}

/// L'identité de cette machine, ou ce qui manque pour l'avoir.
///
/// **ELLE EST LUE AVANT D'OUVRIR QUOI QUE CE SOIT.** Une machine non enrôlée
/// doit l'apprendre tout de suite, et non après vingt secondes passées à joindre
/// un annuaire qui l'aurait de toute façon renvoyée.
fn identite(dossier: &std::path::Path) -> Result<asl_client::Identite, Issue> {
    etat::lire(dossier).map_err(|quoi| Issue::Configuration(quoi.to_string()))
}
