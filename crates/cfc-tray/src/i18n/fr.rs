//! French strings. Same keys as `en.rs`, translated rather than glossed, and
//! addressed to the user as « vous ».

pub(super) const STRINGS: &[(&str, &str)] = &[
    // Menu
    ("menu_pause", "Mettre en pause"),
    ("menu_resume_now", "Reprendre maintenant"),
    ("menu_open", "Ouvrir Colony Firewall"),
    ("menu_quit", "Quitter l'icône"),
    ("menu_quit_asking", "Quitter et ne plus demander"),
    ("pause_5_min", "Pendant 5 min"),
    ("pause_30_min", "Pendant 30 min"),
    ("pause_1_h", "Pendant 1 h"),
    ("pause_default", "Durée par défaut du démon"),
    // Status line and tooltip
    ("status_connecting", "Connexion à colony-firewalld…"),
    ("status_unreachable", "Démon injoignable : {hint}"),
    (
        "status_not_enforcing",
        "Filtrage INACTIF : règle nft chargée ?",
    ),
    ("status_paused", "En pause"),
    ("status_paused_for", "En pause : reprise dans {time}"),
    ("status_enforcing", "Filtrage actif"),
    ("status_prompt_waiting", "{count} demande en attente"),
    ("status_prompts_waiting", "{count} demandes en attente"),
    (
        "status_program_blocked",
        "{count} programme bloqué sans règle",
    ),
    (
        "status_programs_blocked",
        "{count} programmes bloqués sans règle",
    ),
    // Incoming connections, when something is wrong
    (
        "status_in_not_filtered",
        "Connexions entrantes NON filtrées malgré le réglage",
    ),
    ("status_in_left_off", "Connexions entrantes non filtrées"),
    (
        "status_in_ssh_unknown",
        "SSH est utilisé, mais son port n'a pas été trouvé : démarrez-le, puis activez le filtrage",
    ),
    (
        "status_in_drops_all",
        "Connexions entrantes : tout est refusé, sauf les ports ouverts par numéro",
    ),
    (
        "status_in_sshd_no_rule",
        "sshd écoute sur le port {port} et aucune règle ne le laisse entrer",
    ),
    (
        "hint_socket_missing",
        "démon arrêté ? (systemctl status colony-firewalld)",
    ),
    (
        "hint_permission_denied",
        "pas d'accès au socket : rejoignez le groupe colony-firewall",
    ),
    (
        "hint_stale_socket",
        "socket périmé : redémarrez colony-firewalld",
    ),
    (
        "hint_connect_failed",
        "échec de la connexion : colony-firewalld fonctionne-t-il ?",
    ),
    (
        "hint_read_only",
        "lecture seule : redémarrez l'icône, ou utilisez sudo cfc",
    ),
    ("hint_rpc_error", "le démon a répondu par une erreur"),
    // Prompt bubbles
    ("action_allow_once", "Autoriser une fois"),
    ("action_allow_always", "Toujours autoriser"),
    ("action_deny", "Refuser"),
    ("action_block", "Toujours bloquer"),
    ("action_allow_program", "Autoriser"),
    ("action_block_program", "Bloquer"),
    ("action_not_now", "Pas maintenant"),
    ("action_details", "Détails"),
    ("notify_unknown_process", "Un processus inconnu"),
    ("notify_wants_to_connect", "{name} veut se connecter"),
    ("notify_unknown_address", "inconnue"),
    ("notify_verified_hostname", "nom d'hôte vérifié"),
    ("notify_unverified_hostname", "nom d'hôte non vérifié"),
    ("notify_unknown_destination", "une destination inconnue"),
    (
        "notify_allow_covers_all",
        "« Toujours autoriser » couvre toutes les destinations jusqu'à la suppression de la \
         règle.",
    ),
    (
        "notify_rule_covers_all",
        "« Autoriser » et « Bloquer » couvrent toutes les destinations jusqu'à la suppression de \
         la règle.",
    ),
    (
        "notify_block_covers_all",
        "« Bloquer » couvre toutes les destinations jusqu'à la suppression de la règle.",
    ),
    ("notify_waiting", "Connexions en attente : {count}"),
    (
        "notify_waiting_processes",
        "Connexions en attente : {count} ({processes} processus)",
    ),
    (
        "notify_not_now",
        "« Pas maintenant » le bloque pendant {time} sans redemander.",
    ),
    (
        "notify_not_now_destination",
        "« Pas maintenant » bloque cette destination pendant {time} sans redemander.",
    ),
    (
        "notify_pin_to_binary",
        "Autoriser sera lié à ce binaire (chemin modifiable par un utilisateur)",
    ),
    (
        "notify_no_hash",
        "Contenu du fichier non identifié ; aucune autorisation durable ne peut être enregistrée",
    ),
    (
        "notify_undecided",
        "Une règle peut s'appliquer, mais le programme n'a pas pu être entièrement identifié ; \
         votre réponse s'applique à cette connexion.",
    ),
    (
        "notify_undecided_program",
        "Une règle peut s'appliquer, mais le programme n'a pas pu être entièrement identifié.",
    ),
    // Prompt bubbles about incoming connections
    ("action_allow_local", "Autoriser réseau local"),
    ("action_allow_anywhere", "Autoriser depuis partout"),
    ("notify_receives", "{name} reçoit une connexion"),
    (
        "notify_from_local",
        "Depuis {address} (sur le réseau local) vers le port {port} ({protocol})",
    ),
    (
        "notify_from_outside",
        "Depuis {address} (hors du réseau local) vers le port {port} ({protocol})",
    ),
    (
        "notify_from_guest",
        "Depuis {address} (VM ou conteneur) vers le port {port} ({protocol})",
    ),
    (
        "notify_in_rule",
        "« Autoriser » et « Bloquer » valent pour tous ses ports et tout ce qu'il exécute \
         (scripts, jeux). « Réseau local » : tout réseau Wi-Fi ou câblé que vous rejoignez, sans \
         les VPN, et les VM et conteneurs de cet ordinateur ; « partout » ajoute les VPN et \
         Internet.",
    ),
    (
        "notify_in_allow_by_port",
        "Fichier non identifié : « Autoriser » ouvre le port {port} à tout programme qui y \
         écoute, avec un mot de passe administrateur.",
    ),
    (
        "notify_in_by_port",
        "Aucune règle ne peut le désigner : les réponses valent pour le port {port} et tout \
         programme qui y écoute. « Autoriser » demande un mot de passe administrateur.",
    ),
    (
        "notify_in_outside",
        "Cette adresse est hors du réseau local : seul « partout » l'autorise.",
    ),
    (
        "notify_in_guest",
        "Une VM ou un conteneur compte comme réseau local.",
    ),
    (
        "notify_not_now_in",
        "« Pas maintenant » le bloque sans redemander jusqu'à sa relance, et pendant {time} au \
         moins.",
    ),
    ("notify_port", "le port {port}"),
    ("notify_verdict_needed", "Colony Firewall : verdict requis"),
    (
        "notify_pending_one",
        "{count} demande attend un verdict : ouvrez Colony Firewall",
    ),
    (
        "notify_pending_many",
        "{count} demandes attendent un verdict : ouvrez Colony Firewall",
    ),
    ("overflow_title", "Plusieurs demandes sont en attente"),
    (
        "overflow_one",
        "{count} autre demande en attente. Ouvrez Colony Firewall pour y répondre ; sinon, \
         le choix par défaut s'applique à son expiration.",
    ),
    (
        "overflow_many",
        "{count} autres demandes en attente. Ouvrez Colony Firewall pour y répondre ; \
         sinon, le choix par défaut s'applique à leur expiration.",
    ),
    // Follow-ups
    (
        "confirm_allow_always",
        "Règle créée : toujours autoriser {name}",
    ),
    (
        "confirm_deny_always",
        "Règle créée : toujours refuser {name}",
    ),
    (
        "confirm_allow_local",
        "Règle créée : {name} est joignable depuis le réseau local",
    ),
    (
        "confirm_allow_anywhere",
        "Règle créée : {name} est joignable depuis partout",
    ),
    (
        "confirm_deny_in",
        "Règle créée : les autres machines ne peuvent pas joindre {name}",
    ),
    (
        "confirm_still_refused",
        "{address} est hors du réseau local et reste refusée.",
    ),
    (
        "confirm_other_firewall",
        "{name} filtre aussi les connexions entrantes de cet ordinateur. \
         Ce que vous autorisez ici doit l'être là-bas aussi.",
    ),
    (
        "nobody_let_in",
        "{name} : aucune règle n'a été enregistrée, aucune machine n'a donc pu entrer",
    ),
    (
        "nobody_let_in_why",
        "{name} : aucune machine n'a pu entrer ({reason})",
    ),
    (
        "rule_not_saved",
        "{name} : la réponse a été appliquée, mais aucune règle durable n'a été enregistrée",
    ),
    (
        "rule_not_saved_why",
        "{name} : la réponse a été appliquée, mais aucune règle durable n'a été enregistrée \
         ({reason})",
    ),
    (
        "verdict_refused",
        "Votre réponse n'a pas été acceptée : {reason}",
    ),
    (
        "verdict_failed",
        "Le pare-feu n'a pas confirmé votre réponse, qui n'a peut-être pas été appliquée ({error})",
    ),
    (
        "verdict_too_late",
        "Trop tard : le démon a déjà appliqué son choix par défaut",
    ),
    (
        "pause_denied",
        "Impossible de mettre le pare-feu en pause : {reason}",
    ),
    (
        "pause_failed",
        "Impossible de mettre le pare-feu en pause ({error})",
    ),
    (
        "resume_denied",
        "Impossible de réactiver le pare-feu : {reason}",
    ),
    (
        "resume_failed",
        "Impossible de réactiver le pare-feu ({error})",
    ),
    (
        "quit_body",
        "Le pare-feu continue de tourner. Tant que ni cette icône ni l'application n'est \
         ouverte, aucune question n'est posée, et un programme sans règle est bloqué.",
    ),
    (
        "replaced_on_disk",
        "Colony Firewall a été mis à jour. Quittez l'icône depuis son menu puis relancez-la, \
         et redémarrez l'application : d'ici là, le pare-feu refuse leurs réponses et leurs \
         modifications.",
    ),
    (
        "cannot_open_gui",
        "Impossible d'ouvrir Colony Firewall : {program} n'est pas installé ou n'est pas dans \
         le PATH",
    ),
];
