//! French strings. Same keys as `en.rs`, translated rather than glossed, and
//! addressed to the user as « vous ».

pub(super) const STRINGS: &[(&str, &str)] = &[
    // Sidebar
    ("tab_prompts", "Demandes"),
    ("tab_rules", "Règles"),
    ("tab_live", "En direct"),
    ("tab_stats", "Statistiques"),
    ("tab_blocked", "Programmes bloqués"),
    ("tab_incoming", "Connexions entrantes"),
    ("nav_views", "Vues"),
    ("hint_switch_tab", "1-5  changer d'onglet"),
    ("hint_switch_tab_blocked", "1-6  changer d'onglet"),
    ("hint_keys_title", "Touches pour la demande du haut :"),
    ("hint_allow_once", "A  autoriser une fois"),
    ("hint_block_once", "D  bloquer pour l'instant"),
    ("hint_deny_once", "D  bloquer une fois"),
    ("hint_not_now", "D  pas maintenant"),
    ("hint_allow_program", "Maj+A deux fois  toujours autoriser"),
    ("hint_block_program", "Maj+D deux fois  toujours bloquer"),
    // Header and status log
    ("title_prompts", "Demandes en attente"),
    ("title_live", "Connexions en direct"),
    ("badge_connecting", "connexion en cours"),
    ("badge_paused", "en pause"),
    ("badge_reconnecting", "reconnexion"),
    ("badge_connected", "connecté"),
    ("badge_disconnected", "déconnecté"),
    ("badge_not_enforcing", "filtrage inactif"),
    ("badge_no_kernel", "partie noyau inactive"),
    ("button_pause", "Pause"),
    ("button_resume", "Reprendre"),
    ("button_reconnect", "Reconnecter"),
    ("button_reconnect_in", "Reconnecter ({secs} s)"),
    ("log_dismiss_all", "tout effacer"),
    ("read_only_banner", "Cette copie est en lecture seule : le démon a refusé la modification."),
    ("unknown", "inconnu"),
    (
        "log_prompt_expired",
        "{prompt} : demande expirée -> {verdict} par défaut",
    ),
    (
        "log_prompt_over",
        "{prompt} : cette demande est terminée, aucune réponse à donner",
    ),
    (
        "log_customized_prompt_gone",
        "la demande en cours de personnalisation a disparu ; Enregistrer crée désormais une \
         nouvelle règle",
    ),
    (
        "log_list_rules_failed",
        "échec de la lecture des règles : {error}",
    ),
    (
        "log_list_blocked_failed",
        "échec de la lecture des programmes bloqués : {error}",
    ),
    (
        "log_decide_blocked_failed",
        "aucune règle n'a été enregistrée pour le programme bloqué : {error}",
    ),
    ("log_in_allowed_local", "règle enregistrée : le réseau local peut joindre {name}"),
    ("log_in_allowed_anywhere", "règle enregistrée : toute adresse peut joindre {name}"),
    ("log_in_blocked", "règle enregistrée : les connexions entrantes vers {name} sont refusées"),
    (
        "log_in_blocked_later",
        "règle enregistrée : les connexions entrantes vers {name} seront refusées dès que le \
         filtrage sera actif",
    ),
    ("log_rule_deleted", "règle supprimée"),
    (
        "log_rule_already_gone",
        "la règle n'existait déjà plus sur le démon",
    ),
    ("log_delete_failed", "échec de la suppression : {error}"),
    (
        "log_prompt_already_expired",
        "demande déjà expirée : le démon y a répondu",
    ),
    ("log_verdict_failed", "échec du verdict : {error}"),
    (
        "log_verdict_failed_pending",
        "échec du verdict : {error} ; la demande attend toujours une réponse",
    ),
    (
        "log_waiting_for_admin",
        "En attente de l'autorisation de l'administrateur...",
    ),
    (
        "log_confirm_allow_program",
        "appuyez à nouveau sur Maj+A pour confirmer : {consequence}",
    ),
    (
        "log_confirm_block_program",
        "appuyez à nouveau sur Maj+D pour confirmer : {consequence}",
    ),
    (
        "log_always_needs_button",
        "{consequence} : la fenêtre a pris le focus après l'arrivée de cette demande, seul le \
         bouton de la carte peut donc le faire",
    ),
    (
        "log_in_keys_cannot_allow",
        "aucune touche ne laisse entrer une autre machine : utilisez les boutons de la carte",
    ),
    (
        "log_in_keys_cannot_save",
        "aucune touche ne laisse entrer une autre machine : cliquez sur Enregistrer",
    ),
    (
        "log_in_confirm_enable",
        "cliquez à nouveau pour laisser entrer d'autres machines : {summary}",
    ),
    (
        "log_in_on",
        "les connexions entrantes sont maintenant bloquées sauf si une règle les autorise",
    ),
    ("log_in_off", "les connexions entrantes ne sont plus filtrées"),
    (
        "log_in_off_until_boot",
        "les connexions entrantes ne sont plus filtrées, mais elles le seront peut-être de \
         nouveau au prochain démarrage : {error}",
    ),
    (
        "log_in_failed",
        "le filtrage des connexions entrantes n'a pas pu être changé : {error}",
    ),
    (
        "log_in_losses",
        "rien n'a changé pour les connexions entrantes : l'onglet « Connexions entrantes » dit \
         ce que vous perdriez",
    ),
    ("log_in_state", "connexions entrantes : {state}"),
    ("log_enforcement_paused", "filtrage en pause : {resume}"),
    ("log_enforcement_resumed", "filtrage repris"),
    ("log_pause_failed", "échec de la pause : {error}"),
    (
        "log_save_rule_failed",
        "échec de l'enregistrement de la règle : {error}",
    ),
    (
        "log_toggle_rule_failed",
        "échec de la modification de la règle : {error}",
    ),
    (
        "log_rule_saved",
        "règle enregistrée : {summary}, {duration}",
    ),
    (
        "log_rule_saved_disabled",
        "règle enregistrée : {summary}, {duration}, désactivée",
    ),
    (
        "log_daemon_unreachable",
        "démon injoignable, nouvelle tentative...",
    ),
    (
        "log_daemon_unreachable_hint",
        "démon injoignable, nouvelle tentative... - {hint}",
    ),
    (
        "error_no_lasting_rule",
        "la réponse a été appliquée, mais aucune règle durable n'a été enregistrée",
    ),
    (
        "error_rule_unconfirmed",
        "le verdict a été appliqué, mais ce démon n'a pas confirmé de règle permanente ; \
         redémarrez le démon mis à jour",
    ),
    // Verdicts, durations and provenance
    ("verb_allows", "autorise"),
    ("verb_denies", "refuse"),
    ("verb_rejects", "rejette"),
    ("verb_answers", "répond"),
    ("past_allowed", "autorisée"),
    ("past_denied", "refusée"),
    ("past_rejected", "rejetée"),
    ("past_answered", "traitée"),
    ("action_allow", "autoriser"),
    ("action_deny", "refuser"),
    ("action_reject", "rejeter"),
    ("duration_once", "une fois"),
    ("duration_until_restart", "jusqu'au redémarrage"),
    ("duration_always", "toujours"),
    ("duration_seconds", "secondes"),
    ("resume_manually", "jusqu'à une reprise manuelle"),
    ("resume_now", "reprise en cours..."),
    ("resume_in", "reprise dans {time}"),
    ("uptime_days", "{days} j {hours} h"),
    ("provenance_verified", "vérifié"),
    ("provenance_pkg_verified", "{package} (vérifié)"),
    ("provenance_modified", "MODIFIÉ depuis l'installation"),
    (
        "provenance_pkg_modified",
        "{package} - MODIFIÉ depuis l'installation",
    ),
    ("provenance_unpackaged", "ne provient pas d'un paquet"),
    ("provenance_pkg_unverified", "{package} (non vérifié)"),
    // Prompts
    ("prompts_empty_title", "Aucune demande en attente"),
    (
        "prompts_empty_body",
        "Les connexions qu'aucune règle ne tranche apparaîtront ici, pour que vous les \
         autorisiez ou les bloquiez.",
    ),
    (
        "prompts_empty_keys",
        "Clavier, sur la demande du haut : A autoriser une fois / D bloquer pour l'instant ; \
         Maj+A deux fois pour toujours autoriser ce programme, Maj+D deux fois pour toujours le \
         bloquer, sur une demande arrivée pendant que cette fenêtre avait le focus.",
    ),
    (
        "prompts_empty_keys_grouped",
        "Clavier, sur la demande du haut : A autorise et D bloque la connexion affichée, une \
         seule fois ; Maj+A deux fois pour toujours autoriser le programme, Maj+D deux fois \
         pour toujours le bloquer, sur une demande arrivée pendant que cette fenêtre avait le \
         focus. Aucune touche n'autorise une connexion entrante, et D y vaut « Pas maintenant \
         ».",
    ),
    ("prompt_row_program", "Programme"),
    ("prompt_row_path", "Chemin"),
    ("prompt_row_cmdline", "Commande"),
    ("prompt_row_process", "Processus"),
    ("prompt_row_user", "Utilisateur"),
    ("prompt_row_cwd", "Dossier"),
    ("prompt_row_binding", "Fichier"),
    ("prompt_row_checksum", "Empreinte"),
    ("prompt_row_package", "Paquet"),
    ("prompt_row_source", "Source"),
    ("prompt_row_remote", "Distant"),
    ("prompt_row_peer", "Depuis"),
    ("prompt_row_local_port", "Port local"),
    ("prompt_row_service", "Service"),
    ("prompt_row_protocol", "Protocole"),
    ("prompt_row_started", "Début"),
    (
        "prompt_binding_no_hash",
        "Contenu non identifié ; aucune autorisation durable possible",
    ),
    (
        "prompt_binding_pinned",
        "« Autoriser ce programme » sera lié à ce fichier précis",
    ),
    ("prompt_binding_pinned_in", "L'autorisation sera liée à ce fichier précis"),
    (
        "prompt_note_user_writable",
        "(chemin modifiable par un utilisateur)",
    ),
    ("prompt_note_not_hashed", "(sans empreinte)"),
    ("prompt_note_verified_name", "(nom vérifié)"),
    ("prompt_note_unverified_name", "(nom non vérifié)"),
    ("prompt_note_peer_local", "(sur le réseau local)"),
    ("prompt_note_peer_outside", "(hors du réseau local)"),
    ("prompt_note_peer_guest", "(VM ou conteneur)"),
    (
        "prompt_undecided",
        "La règle « {rule} » peut s'appliquer, mais le programme n'a pas pu être entièrement \
         identifié ; votre réponse s'applique à cette connexion.",
    ),
    (
        "prompt_undecided_program",
        "La règle « {rule} » peut s'appliquer, mais le programme n'a pas pu être entièrement \
         identifié.",
    ),
    ("prompt_pid", "pid {pid}"),
    ("prompt_pid_parent", "pid {pid} (pid parent {ppid})"),
    ("prompt_incoming", "Connexion entrante"),
    ("prompt_outgoing", "Connexion sortante"),
    ("prompt_this_program", "ce programme"),
    ("prompt_others_none", "Aucune autre connexion"),
    ("prompt_others_one", "+1 autre connexion"),
    ("prompt_others", "+{count} autres connexions"),
    ("prompt_processes", "{count} processus"),
    ("prompt_details_show", "{line} (afficher)"),
    ("prompt_details_hide", "{line} (masquer)"),
    ("prompt_command_lines", "Commandes différentes, 5 au plus :"),
    ("prompt_other_targets", "Autres destinations, les 5 dernières :"),
    ("prompt_same_target", "Même destination que celle affichée"),
    ("prompt_other_peers", "Autres adresses, les 5 dernières :"),
    ("prompt_peer_to_port", "{peer} vers le port {port}"),
    ("prompt_same_peer", "Même adresse que celle affichée"),
    ("prompt_over", "Cette demande est terminée"),
    ("prompt_answering", "Réponse envoyée, en attente du démon"),
    ("prompt_action_allow_program", "Autoriser ce programme"),
    ("prompt_action_block_program", "Bloquer ce programme"),
    ("prompt_action_block_once", "Bloquer pour l'instant"),
    ("prompt_action_allow_once", "Autoriser une fois"),
    (
        "prompt_action_allow_connection",
        "Autoriser cette connexion uniquement",
    ),
    ("prompt_action_allow_local", "Autoriser depuis le réseau local"),
    ("prompt_action_allow_anywhere", "Autoriser depuis partout"),
    ("prompt_action_block_port", "Bloquer ce port"),
    (
        "prompt_consequence_allow_connection",
        "Aucune règle créée ; toute autre connexion de ce programme fera l'objet d'une nouvelle \
         demande",
    ),
    (
        "prompt_consequence_block_for",
        "Refuser {program} sans demander pendant {time}, puis redemander",
    ),
    (
        "prompt_consequence_block_destination_for",
        "Refuser cette destination sans demander pendant {time}, puis redemander",
    ),
    (
        "prompt_consequence_block_now",
        "Refuser ce qui attend et redemander à la prochaine connexion",
    ),
    (
        "prompt_consequence_allow_program",
        "Toujours autoriser {program} à se connecter",
    ),
    (
        "prompt_consequence_block_program",
        "Toujours empêcher {program} de se connecter",
    ),
    (
        "prompt_consequence_block_once",
        "Refuser cette connexion uniquement et redemander la prochaine fois",
    ),
    (
        "prompt_consequence_allow_once",
        "Autoriser cette connexion uniquement et redemander la prochaine fois",
    ),
    (
        "prompt_consequence_allow_local",
        "Les réseaux Wi-Fi ou câblés que vous rejoignez (sans VPN), les VM et conteneurs d'ici \
         peuvent joindre {program}, sur tous ses ports, pour votre utilisateur seulement",
    ),
    (
        "prompt_consequence_allow_anywhere",
        "Toute adresse peut joindre {program}, Internet compris, sur tous ses ports, pour votre \
         utilisateur seulement",
    ),
    ("prompt_consequence_block_in", "Refuser toute connexion entrante vers {program}"),
    (
        "prompt_consequence_allow_local_port",
        "Les réseaux Wi-Fi ou câblés que vous rejoignez (sans VPN), les VM et conteneurs d'ici \
         peuvent joindre le port {port}, quel que soit le programme qui y écoute",
    ),
    (
        "prompt_consequence_allow_anywhere_port",
        "Toute adresse peut joindre le port {port}, Internet compris, quel que soit le \
         programme qui y écoute",
    ),
    (
        "prompt_consequence_block_port",
        "Refuser toute connexion entrante vers le port {port}, quel que soit le programme qui y \
         écoute",
    ),
    (
        "prompt_consequence_not_now_in",
        "Refuser les connexions entrantes vers {program} sans demander jusqu'à sa relance, et \
         pendant {time} au moins",
    ),
    ("prompt_key_target", "A / D répondent à cette demande"),
    (
        "prompt_key_target_once",
        "A / D répondent pour la connexion affichée",
    ),
    (
        "prompt_key_target_in",
        "D vaut « Pas maintenant » ; pour autoriser, utilisez les boutons de la carte",
    ),
    ("prompt_customize_title", "Personnaliser"),
    (
        "prompt_customize_consequence",
        "Choisir la durée, une destination ou cette connexion uniquement",
    ),
    (
        "prompt_customize_consequence_in",
        "Choisir la durée, un port, une adresse ou cette connexion uniquement",
    ),
    (
        "prompt_cannot_allow",
        "Le contenu du fichier de ce programme n'a pas pu être identifié : aucune autorisation \
         durable ne peut être enregistrée pour lui, mais un blocage durable le peut.",
    ),
    (
        "prompt_cannot_block",
        "Aucune règle ne peut désigner ce programme : il n'y a pas de réponse durable pour lui \
         ici.",
    ),
    (
        "prompt_in_covers",
        "Autoriser et Bloquer valent pour tous ses ports et tout ce qu'il exécute (scripts, \
         jeux).",
    ),
    (
        "prompt_in_allow_by_port",
        "Fichier non identifié : Autoriser ouvre le port {port} à tout programme qui y écoute, \
         avec un mot de passe administrateur.",
    ),
    (
        "prompt_in_by_port",
        "Aucune règle ne peut le désigner : les réponses valent pour le port {port} et tout \
         programme qui y écoute. Autoriser demande un mot de passe administrateur.",
    ),
    (
        "prompt_customize",
        "Personnaliser cette règle avant de la créer",
    ),
    (
        "prompt_unscopable",
        "Aucun chemin d'exécutable pour cette connexion : une règle « ce programme » aurait \
         un programme vide et s'appliquerait à tout, seules les réponses ponctuelles sont \
         donc proposées.",
    ),
    (
        "prompt_no_deadline",
        "aucun délai : en attente de votre réponse",
    ),
    (
        "prompt_countdown",
        "le démon {verb} automatiquement dans {time}",
    ),
    ("copy", "copier"),
    // The prompt window
    ("card_wants", "veut se connecter"),
    ("card_receives", "reçoit une connexion"),
    ("card_unidentified", "programme non identifié"),
    ("card_unknown", "Programme inconnu"),
    ("card_unknown_target", "Destination inconnue"),
    ("card_answering", "réponse envoyée"),
    ("card_queue", "1 sur {count}"),
    ("card_port", "port {port}"),
    ("card_to_port", "vers le port {port}"),
    ("card_allow", "Autoriser"),
    ("card_allow_local", "réseau local"),
    ("card_block", "Bloquer"),
    ("card_not_now", "Pas maintenant"),
    ("card_until_relaunch", "jusqu'à relance, {time}+"),
    ("card_until_restart", "jusqu'à relance"),
    ("card_details", "Détails"),
    (
        "card_note_rule",
        "Les deux créent une règle pour toutes ses connexions.",
    ),
    (
        "card_note_pinned",
        "Les deux créent une règle pour toutes ses connexions. Autoriser est lié à ce fichier \
         précis.",
    ),
    (
        "card_note_once",
        "Non identifié : seule cette connexion peut être autorisée. Bloquer crée une règle \
         pour toutes.",
    ),
    (
        "card_note_no_rule",
        "Aucune règle ne peut le désigner : seule cette connexion peut être autorisée.",
    ),
    (
        "card_note_no_rule_quiet",
        "Aucune règle ne peut le désigner : seule cette connexion peut être autorisée. \
         « Pas maintenant » refuse cette destination pendant {time}.",
    ),
    ("card_note_in", "Vaut pour tous ses ports et ce qu'il exécute (scripts, jeux)."),
    ("card_note_in_local", "« Réseau local » : Wi-Fi ou câble, sans les VPN."),
    (
        "card_note_in_outside",
        "Cette adresse est hors du réseau local : seul « partout » l'autorise.",
    ),
    ("card_note_in_guest", "Une VM ou un conteneur compte comme réseau local."),
    ("card_note_in_pinned", "Autoriser est lié à ce fichier."),
    (
        "card_note_in_allow_by_port",
        "Fichier non identifié : Autoriser ouvre le port {port} à tout programme, avec un mot de \
         passe.",
    ),
    (
        "card_note_in_by_port",
        "Les réponses portent sur le port {port}, pas sur le programme. Autoriser demande un mot \
         de passe.",
    ),
    (
        "incoming_other_firewall",
        "{name} filtre aussi les connexions entrantes de cet ordinateur. \
         Ce que vous autorisez ici doit l'être là-bas aussi.",
    ),
    // Rules
    ("rules_add", "+ Ajouter une règle"),
    ("rules_search", "Rechercher par nom / exécutable / hôte"),
    ("rules_count_one", "1 règle"),
    ("rules_count", "{count} règles"),
    ("rules_count_filtered", "{shown}/{count} règles"),
    (
        "rules_truncated",
        "Affichage des {shown} premières règles sur {count} correspondantes. Utilisez la \
         recherche pour trouver les autres.",
    ),
    ("rules_empty_title", "Aucune règle pour l'instant"),
    (
        "rules_empty_body",
        "Cliquez sur « + Ajouter une règle » ou répondez à une demande avec une option \
         permanente.",
    ),
    (
        "rules_no_match",
        "Aucune règle ne correspond à « {filter} »",
    ),
    ("rules_col_on", "actif"),
    ("rules_col_action", "action"),
    ("rules_col_duration", "durée"),
    ("rules_col_name", "nom / portée"),
    ("rules_col_created", "créée"),
    ("rules_col_hits", "accès"),
    ("rules_hits", "accès : {count}"),
    ("rules_on", "oui"),
    ("rules_off", "non"),
    ("rules_confirm_on", "oui ?"),
    ("rules_confirm_delete", "Confirmer ?"),
    ("rules_delete", "Supprimer"),
    ("rules_edit", "Modifier"),
    ("rules_unnamed", "(sans nom)"),
    // Blocked programs
    ("blocked_loading", "Lecture de la liste..."),
    ("blocked_empty_title", "Aucun programme bloqué"),
    (
        "blocked_empty_body",
        "Un programme apparaît ici quand ses connexions, ou des connexions vers lui, ont été \
         refusées sans règle : bloqué pour l'instant, demande restée sans réponse, aucune \
         application ni icône lancée pour demander, ou service système, pour lequel rien n'est \
         demandé.",
    ),
    (
        "blocked_intro",
        "Refusés sans règle. Autoriser et Bloquer enregistrent une règle durable. Le démon \
         oublie cette liste à son redémarrage.",
    ),
    ("blocked_section_out", "Sortant"),
    ("blocked_section_in", "Entrant, vos programmes"),
    ("blocked_section_system", "Entrant, services système"),
    (
        "blocked_not_filtered",
        "Les connexions entrantes ne sont pas filtrées : rien de ce qui suit n'est refusé en ce \
         moment. Autoriser et Bloquer enregistrent des règles qui compteront une fois le filtrage \
         actif.",
    ),
    ("blocked_refused_before", "Refus quand le filtrage était actif : {count}"),
    ("blocked_open_now", "Pas refusé en ce moment"),
    (
        "blocked_system_intro",
        "Services de tout l'ordinateur, et ports dont le programme n'a pas été trouvé. En \
         autoriser un demande un mot de passe administrateur.",
    ),
    ("blocked_reason_for_now", "Bloqué pour l'instant"),
    ("blocked_reason_unanswered", "Demande restée sans réponse"),
    ("blocked_reason_no_ui", "Personne à qui demander"),
    ("blocked_reason_never_asked", "Refusé sans demander"),
    ("blocked_reason_outside_rule", "Non couvert par sa règle"),
    ("blocked_reason_unspecified", "Aucune règle"),
    ("blocked_refused", "{reason}. Refus : {count}"),
    ("blocked_last_target", "Dernière destination : {target}"),
    ("blocked_last_peer", "Dernière adresse : {peer}, vers le port {port}"),
    ("blocked_last_time", "Dernier refus : {time}"),
    ("blocked_quiet", "Refusé sans demander jusqu'au {time}"),
    (
        "blocked_quiet_restart",
        "Refusé sans demander jusqu'à sa relance, et au moins jusqu'au {time}",
    ),
    ("blocked_quiet_until_restart", "Refusé sans demander jusqu'à sa relance"),
    ("blocked_never_asks", "Colony Firewall ne pose pas la question pour celui-ci"),
    (
        "blocked_asks_again",
        "Sa prochaine connexion fera l'objet d'une demande",
    ),
    ("blocked_asks_again_in", "La prochaine connexion vers lui fera l'objet d'une demande"),
    (
        "blocked_cannot_allow",
        "Le fichier de ce programme n'a pas pu être identifié : il peut seulement être bloqué \
         ici.",
    ),
    (
        "blocked_by_port",
        "Autoriser et Bloquer portent sur le port {port}, quel que soit le programme qui y \
         écoute.",
    ),
    (
        "blocked_own_by_port",
        "Plusieurs programmes se partagent le port {port}, ou celui-ci n'a pas pu être \
         identifié : Autoriser et Bloquer portent sur le port, quel que soit le programme qui y \
         écoute. Autoriser demande un mot de passe administrateur.",
    ),
    (
        "blocked_leftover",
        "Refusé sans demander : en général le reste d'un appel ou d'une page web, rien à \
         autoriser sauf si vous faites tourner un serveur sur le port {port}.",
    ),
    ("blocked_port", "le port {port}"),
    ("receiver_other_user", "Programme d'un autre utilisateur (uid {uid})"),
    ("receiver_unknown", "Programme qui n'a pas pu être identifié (uid {uid})"),
    ("receiver_none", "Aucun programme trouvé (non identifié, ou une partie du noyau comme WireGuard)"),
    ("in_on_title", "Bloquées sauf si une règle les autorise"),
    (
        "in_on_text",
        "Colony Firewall pose la question la première fois qu'une autre machine se connecte à \
         l'un de vos programmes.",
    ),
    (
        "in_cannot_ask",
        "Le démon ne pose aucune question sur les connexions entrantes, et seules les règles sur \
         un port en laissent entrer. Raison : {reason}.",
    ),
    ("in_off_title", "Non filtrées"),
    (
        "in_off_text",
        "Les autres machines peuvent joindre tout programme à l'écoute ici, sauf si un autre \
         pare-feu les arrête.",
    ),
    ("in_not_loaded_title", "Filtrage activé, mais rien n'est filtré"),
    (
        "in_not_loaded_text",
        "Le noyau n'a aucune règle chargée pour les connexions entrantes : tout entre. Activez \
         le filtrage à nouveau, ou désactivez-le aussi pour les prochains démarrages.",
    ),
    ("in_until_boot_title", "Bloquées, mais seulement jusqu'au prochain démarrage"),
    (
        "in_until_boot_text",
        "Les règles sont chargées dans le noyau, mais le réglage enregistré est désactivé.",
    ),
    ("in_drops_title", "Tout est refusé, sauf les ports qu'une règle ouvre par leur numéro"),
    (
        "in_drops_text",
        "Le démon ne lit pas la file : vos autres règles ne laissent rien entrer. Redémarrez-le \
         : sudo systemctl restart colony-firewalld",
    ),
    ("in_unknown_title", "Inconnu"),
    (
        "in_unknown_text",
        "Le démon n'a pas pu lire les règles du noyau, ou a mis trop de temps : cette page ne \
         peut pas dire si les connexions entrantes sont filtrées.",
    ),
    (
        "in_old_daemon",
        "Le démon ne le dit pas. Il tourne avec --dry-run et ne filtre rien, ou il est plus \
         ancien que cette application. Dans ce cas, redémarrez-le : sudo systemctl restart \
         colony-firewalld",
    ),
    ("in_not_connected", "Non connecté au démon."),
    (
        "in_paused",
        "En pause : aucune question n'est posée, et les connexions qu'aucune règle n'autorise \
         restent refusées.",
    ),
    (
        "off_ssh_unknown",
        "Laissé désactivé à l'installation : SSH est utilisé et son port n'a pas été trouvé. \
         Vérifiez que SSH est lancé, puis cliquez sur « Activer... » et gardez son port ouvert.",
    ),
    (
        "off_tunnel",
        "Laissé désactivé à l'installation : SSH passe peut-être par {interface}. Soit aucune \
         règle connue n'ouvre son port, soit SSH n'est pas ouvert à ceux qui passent par lui.",
    ),
    ("off_failed", "Laissé désactivé à l'installation : {error}"),
    (
        "off_boot",
        "Laissé désactivé à l'installation : l'ordinateur n'avait pas fini de démarrer après 5 \
         minutes.",
    ),
    (
        "off_end",
        "« Désactiver » laisse les connexions entrantes ouvertes et supprime ce message.",
    ),
    ("incoming_sshd_no_rule", "sshd écoute sur le port {port} et aucune règle ne le laisse entrer"),
    (
        "incoming_ssh_unprotected",
        "SSH sur le port {port} se ferme si Colony Firewall s'arrête : sa règle n'est pas une \
         règle durable pour TCP et ce port seuls, une autre règle pourrait le refuser, ou un VPN \
         a des adresses du réseau local auquel il est ouvert",
    ),
    ("in_switch_on", "Activer..."),
    ("in_allow_more", "Autoriser..."),
    ("in_switch_off", "Désactiver"),
    (
        "in_off_confirm",
        "Les autres machines pourront joindre tout programme à l'écoute ici, sauf si un autre \
         pare-feu les arrête. Un mot de passe administrateur est demandé.",
    ),
    ("in_listening_title", "Ce qui écoute ici"),
    ("in_read_at", "Lu à {time}"),
    ("in_read_again", "Relire"),
    ("in_read_failed", "La liste n'a pas pu être lue : {error}"),
    ("in_row_ports", "Ports"),
    ("in_none", "Aucun programme n'écoute pour d'autres machines."),
    ("incoming_temporary", "Autres ports UDP, peut-être temporaires"),
    ("in_allowed_local", "Autorisé : réseau local"),
    ("in_allowed_anywhere", "Autorisé : partout"),
    ("in_allowed_partly", "Autorisé : en partie"),
    ("in_rule_local", "Règle : réseau local"),
    ("in_rule_anywhere", "Règle : partout"),
    ("in_rule_partly", "Règle : en partie"),
    ("in_sessions_title", "Connectés depuis une autre machine en ce moment"),
    ("in_session", "{peer} vers {program}, port {port}"),
    ("in_session_lost", "La connexion reste ouverte, mais ne pourrait pas être rétablie."),
    ("in_sessions_more", "Non affichées : {count}"),
    ("in_open_title", "Ouvert sans règle"),
    ("in_open_intro", "Aucune règle ne peut les fermer :"),
    (
        "in_open_answers",
        "Les réponses du réseau aux questions de cet ordinateur (imprimantes, écrans), pendant \
         6 à 30 secondes",
    ),
    ("in_open_dhcp", "Les réponses DHCP, qui donnent son adresse à cet ordinateur"),
    (
        "in_open_guests",
        "Le DNS et le DHCP pour les machines virtuelles et les conteneurs de cet ordinateur : \
         libvirt, LXC, Incus, Waydroid, et Podman pour le DNS seulement",
    ),
    (
        "incoming_closed_ports",
        "Connexions vers des ports fermés refusées par le noyau, non listées : {n}",
    ),
    (
        "in_docker",
        "Les ports publiés par Docker, ou par Podman lancé en root, ne sont pas filtrés par \
         Colony Firewall. Ceux des conteneurs lancés sans root le sont : ils apparaissent sous \
         le nom rootlessport ou pasta, et une seule règle les couvre tous.",
    ),
    ("in_setup_title", "Ce qui reste ouvert"),
    (
        "in_setup_intro",
        "Ces programmes attendent des connexions d'autres machines. Choisissez ceux qu'elles \
         peuvent joindre. Les autres sont bloqués jusqu'à ce que vous les autorisiez.",
    ),
    ("in_choice_closed", "Bloqué"),
    ("in_choice_local", "Réseau local"),
    ("in_choice_anywhere", "Partout"),
    ("in_already", "Déjà autorisé par une règle"),
    (
        "in_for_now",
        "La règle qui l'autorise prend fin, ou ne vaut que si Colony Firewall tourne.",
    ),
    ("in_keep_for_good", "Garder ouvert durablement"),
    ("in_kept_for_good", "Gardé ouvert durablement"),
    ("in_published", "Non filtré"),
    (
        "in_published_note",
        "Docker publie ce port : les autres machines l'atteignent, quoi que disent vos règles.",
    ),
    ("in_partly", "Une règle laisse déjà entrer certaines adresses, ou certains de ses ports"),
    ("in_refused", "Une de vos règles refuse les connexions vers lui : rien n'est proposé."),
    (
        "in_refused_some",
        "Une de vos règles refuse les connexions vers certains de ses ports, quel que soit le \
         choix fait ici.",
    ),
    (
        "in_refused_wins",
        "Une de vos règles refuse les connexions vers lui, quel que soit le choix fait ici.",
    ),
    ("in_by_port", "La règle porte sur le port : tout programme qui y écoute est joignable."),
    (
        "incoming_ssh_local_note",
        "Avec ce choix, personne n'entre par un VPN, et un retour à la version 0.11.1 ferme SSH.",
    ),
    (
        "in_incomplete",
        "La liste n'a pas pu être lue en entier : rien ne peut être activé ni ouvert d'ici.",
    ),
    (
        "in_password",
        "Un mot de passe administrateur est demandé à chaque clic sur ce bouton, pour \
         l'activation et ces règles.",
    ),
    ("in_confirm", "Activer"),
    ("in_confirm_loss", "Activer quand même"),
    ("in_switching", "Activation..."),
    ("in_losses_title", "Ce que vous perdriez"),
    (
        "in_losses_intro",
        "Rien n'a changé. Ces accès se fermeraient. Acceptez chacun d'eux, ou gardez son port \
         ouvert durablement, plus bas.",
    ),
    (
        "in_losses_vpn",
        "Choisissez « Partout » pour tous ses ports, et pour SSH s'il s'agit d'un VPN. Cela \
         marche avec WireGuard, dont le port peut se trouver en fin de liste, avec des serveurs \
         comme ocserv, et avec un programme qui relaie SSH, comme sslh. Avec IPsec, Tailscale, \
         OpenVPN ou PPTP, acceptez la perte.",
    ),
    ("in_accept", "Accepter"),
    ("in_accepted", "Accepté"),
    (
        "in_loss_ssh",
        "SSH sur le port {port} : ceux qu'aucune règle ne laisse entrer ne pourront plus se \
         connecter",
    ),
    ("in_loss_ssh_detail", "Connectés en ce moment : {count}. Une session ouverte le reste."),
    (
        "in_loss_ssh_late",
        "SSH sur le port {port} : il n'était pas dans la liste, et aucune règle ne laisse entrer \
         personne",
    ),
    (
        "in_loss_ssh_late_detail",
        "SSH a démarré après la lecture de la liste. Il figure dans la nouvelle liste, plus \
         bas : choisissez-y qui peut se connecter, puis activez le filtrage à nouveau. Si vous \
         acceptez plutôt la perte, personne ne pourra se connecter par SSH tant qu'aucune règle \
         n'ouvrira son port.",
    ),
    (
        "in_loss_ssh_unknown",
        "SSH est utilisé, mais son port n'a pas été trouvé : le service est activé, et rien \
         n'écoute pour d'autres machines",
    ),
    (
        "in_loss_ssh_unknown_detail",
        "Démarrez le service SSH, cliquez sur « Relire » et gardez son port ouvert. Si vous \
         acceptez plutôt la perte, personne ne pourra se connecter par SSH tant qu'aucune règle \
         n'ouvrira son port. S'il n'écoute que sur 127.0.0.1, rien ne se ferme.",
    ),
    (
        "in_loss_tunnel",
        "SSH par {interface} peut être perdu : aucune règle connue n'ouvre son port, ou SSH \
         n'est pas ouvert à ceux qui passent par lui",
    ),
    (
        "in_loss_tunnel_detail",
        "Connectés en ce moment : {count}. Une session ouverte le reste. Par un VPN, elle est \
         perdue quand le VPN se tait pendant deux minutes, ou quand l'autre machine change \
         d'adresse ou de port.",
    ),
    ("blocked_allow", "Autoriser"),
    ("blocked_block", "Bloquer"),
    // Rule editor
    ("editor_edit_title", "Modifier la règle"),
    ("editor_new_title", "Nouvelle règle"),
    ("editor_keys", "Échap annuler · Entrée enregistrer"),
    ("editor_keys_no_enter", "Échap annuler"),
    ("editor_cancel", "Annuler"),
    ("editor_save", "Enregistrer"),
    ("editor_saving", "Enregistrement..."),
    ("editor_name", "Nom"),
    (
        "editor_name_from_daemon",
        "La règle s'appellera « {name} » ; vous pourrez la renommer ensuite depuis la liste.",
    ),
    ("editor_action", "Action"),
    ("editor_duration", "Durée"),
    ("editor_protocol", "Protocole"),
    (
        "editor_answers_prompt",
        "Enregistrer répond aussi à la connexion en attente avec cette action, si cette règle \
         la couvre. Sinon, la connexion reste sur sa carte.",
    ),
    (
        "editor_answers_program",
        "Enregistrer applique cette règle à toutes les connexions en attente de ce programme. \
         Celles qu'elle ne couvre pas feront l'objet d'une nouvelle demande. Si elle ne couvre \
         pas la connexion affichée, la demande reste sur sa carte.",
    ),
    (
        "editor_answers_program_in",
        "Enregistrer applique cette règle à toutes les connexions en attente vers ce programme. \
         Celles qu'elle ne couvre pas sont refusées ou font l'objet d'une nouvelle demande. Si \
         elle ne couvre pas la connexion affichée, la demande reste sur sa carte.",
    ),
    (
        "editor_answers_once",
        "Enregistrer répond à cette connexion uniquement ({prompt}) et ne crée aucune règle.",
    ),
    (
        "editor_prompt_over",
        "La demande est terminée : aucune connexion n'attend plus cette réponse. Enregistrer \
         crée une nouvelle règle.",
    ),
    (
        "editor_rule_misses_prompt",
        "cette règle ne couvre pas la connexion en attente ({prompt}), donc Enregistrer n'y \
         répondra pas : répondez-y sur sa carte, puis enregistrez à nouveau pour créer cette \
         règle",
    ),
    (
        "editor_prompt_expired_in_flight",
        "la demande a expiré avant que l'enregistrement n'atteigne le démon, donc aucune \
         règle n'a été créée ; enregistrez à nouveau pour créer cette règle",
    ),
    (
        "editor_scope_intro",
        "Au moins un critère ci-dessous est requis :",
    ),
    ("editor_exe", "Chemin de l'exécutable"),
    (
        "editor_numeric_destinations",
        "Les règles de destination utilisent des adresses IP numériques. Les noms DNS servent \
         uniquement au diagnostic.",
    ),
    (
        "editor_legacy_hostname",
        "Nom d'hôte hérité : {host} (règle incertaine ; il faut le retirer pour enregistrer)",
    ),
    (
        "editor_remove_hostname",
        "Retirer le nom d'hôte hérité de cette règle",
    ),
    (
        "editor_dst_net",
        "IP / CIDR de destination (/32 pour une adresse IPv4, /128 pour une adresse IPv6)",
    ),
    ("editor_use_shown_address", "Utiliser l'adresse affichée"),
    ("editor_dst_port", "Port de destination"),
    ("editor_from", "Qui peut se connecter"),
    ("option_from_local", "Réseau local"),
    ("option_from_anywhere", "Partout"),
    ("option_from_net", "Cette adresse ou ce réseau"),
    ("editor_src_net", "Adresse ou réseau (192.168.1.20 ou 192.168.1.0/24)"),
    ("editor_local_port", "Port sur cet ordinateur (vide : tous)"),
    (
        "editor_carried",
        "également limitée à {scope} : conservé à l'enregistrement, modifiable avec cfc",
    ),
    ("protocol_any", "Tous"),
    ("protocol_tcp", "TCP"),
    ("protocol_udp", "UDP"),
    ("protocol_icmp", "ICMP"),
    ("editor_not_listed", "(non proposé)"),
    ("option_allow", "Autoriser"),
    ("option_deny", "Refuser"),
    ("option_reject", "Rejeter"),
    ("option_timed", "Temporisée (durée conservée)"),
    ("option_until_restart", "Jusqu'au redémarrage"),
    ("option_always", "Toujours"),
    ("option_one_hour", "1 heure"),
    ("option_this_connection", "Cette connexion uniquement"),
    // A rule on one line: "incoming from the local network -> *:22 tcp"
    ("scope_line_inbound", "entrant depuis"),
    ("scope_line_from", "depuis"),
    ("scope_line_local", "le réseau local"),
    ("scope_line_any", "partout"),
    ("scope_line_legacy_hostname", "[par nom, incertain]"),
    ("scope_line_pinned", "[ce fichier précis]"),
    ("scope_inbound", "entrant"),
    ("scope_outbound", "sortant"),
    ("scope_direction_unknown", "direction ?"),
    ("scope_from", "depuis {net}"),
    ("scope_src_port", "port source {port}"),
    ("scope_uid", "uid {uid}"),
    ("scope_parent", "parent {exe}"),
    ("scope_sha256", "sha256 {digest}..."),
    ("error_port", "« {port} » n'est pas un port valide"),
    (
        "error_dst_net",
        "IP / CIDR de destination invalide : {error}",
    ),
    ("error_src_net", "adresse ou réseau invalide : {error}"),
    (
        "error_saved_duration",
        "une règle enregistrée doit durer « Jusqu'au redémarrage » ou « Toujours »",
    ),
    (
        "error_once_without_prompt",
        "la connexion en attente a disparu, il n'y a donc plus rien à quoi répondre une fois ; \
         choisissez une autre durée pour enregistrer une règle",
    ),
    (
        "error_timed",
        "seule une règle temporisée existante, de durée positive, peut rester temporisée",
    ),
    (
        "error_hash_required",
        "le fichier de ce programme n'a pas pu être identifié : une autorisation ne peut porter \
         que sur « Cette connexion uniquement »",
    ),
    (
        "error_pinned_program",
        "cette règle est liée à l'empreinte sha256 d'un binaire, son programme ne peut donc \
         pas changer ; ajoutez plutôt une nouvelle règle pour l'autre programme",
    ),
    (
        "error_scope_empty",
        "la règle doit restreindre au moins un critère : exécutable, hôte, réseau, port de \
         destination ou protocole",
    ),
    (
        "error_scope_empty_in",
        "la règle doit préciser au moins un critère : programme, port, protocole ou qui peut se \
         connecter",
    ),
    // Live
    ("live_all", "Tous les verdicts"),
    ("live_allowed", "Autorisées"),
    ("live_denied", "Refusées"),
    ("live_resume_new", "Reprendre ({count} nouvelles)"),
    ("live_filter", "Filtrer par processus / hôte / IP / port"),
    ("live_rows", "{shown}/{total} lignes"),
    ("live_col_time", "heure"),
    ("live_col_proto", "proto"),
    ("live_col_process", "processus"),
    ("live_col_dest", "vers / depuis"),
    ("live_from_peer", "depuis {peer} vers le port {port}"),
    ("live_col_verdict", "verdict"),
    ("live_no_traffic", "(aucun trafic observé pour l'instant)"),
    ("live_no_match", "(aucune ligne ne correspond au filtre)"),
    ("live_make_rule", "créer une règle"),
    // Stats
    ("stats_waiting", "En attente de l'état du démon..."),
    (
        "stats_not_enforcing_body",
        "Aucun paquet vu : la règle NFQUEUE nftables/iptables est-elle chargée ? (Attendu \
         aussi avec --dry-run.)",
    ),
    (
        "stats_no_kernel_body",
        "Les programmes eBPF du pare-feu ne sont pas chargés. Il peut alors ne pas trouver \
         quel programme a ouvert une connexion, et bloque cette connexion sans demander. Le \
         journal de colony-firewalld dit pourquoi ils manquent.",
    ),
    ("stats_rules_skipped", "règles ignorées"),
    (
        "stats_rules_skipped_body",
        "{count} règle(s) enregistrée(s) sur le disque n'ont pas pu être chargées et ne sont \
         PAS appliquées.",
    ),
    (
        "stats_paused_body",
        "Les connexions sortantes qu'aucune règle ne tranche passent sans question : {resume}. \
         Les règles s'appliquent toujours, et la pause n'ouvre rien aux autres machines.",
    ),
    ("stats_daemon_version", "version du démon"),
    ("stats_uptime", "en service depuis"),
    ("stats_rules", "règles"),
    ("stats_pending", "demandes en attente"),
    ("stats_seen", "connexions vues"),
    ("stats_allowed", "autorisées"),
    ("stats_denied", "refusées"),
    ("stats_prompt_timeout", "délai des demandes"),
    ("stats_on_timeout", "sortant, à l'expiration"),
    ("stats_no_ui", "sortant, sans interface"),
    (
        "stats_session_note",
        "Les répartitions ci-dessous couvrent uniquement cette session ({count} événements \
         observés depuis l'ouverture de la fenêtre).",
    ),
    ("stats_top_apps", "Applications principales (session)"),
    ("stats_top_dests", "Destinations principales (session)"),
    ("stats_columns", "conn. / autor. / refus"),
    ("stats_nothing", "(rien d'observé pour l'instant)"),
    ("stats_other", "(autres)"),
    // Preferences
    ("preferences_cat_prompts", "Demandes"),
    ("preferences_cat_notifications", "Notifications"),
    ("preferences_prompts_desc", "Ce qui se passe quand une connexion attend votre réponse."),
    ("preferences_notifications_desc", "Comment une demande vous est posée."),
    ("preferences_about_desc", "Cette application, le démon auquel elle parle et l'emplacement de ses fichiers."),
    ("preferences_section_language", "Langue"),
    ("preferences_language_desc", "La langue de cette fenêtre et de l'icône de notification. L'icône suit à son prochain démarrage."),
    ("preferences_language", "Langue de l'interface"),
    ("preferences_language_row_desc", "La commande cfc reste en anglais."),
    ("preferences_language_system", "Langue du système"),
    ("preferences_language_en", "English"),
    ("preferences_language_fr", "Français"),
    ("preferences_section_arrival", "À l'arrivée d'une demande"),
    ("preferences_arrival_desc", "Une demande retient les connexions d'un programme jusqu'à votre réponse ou jusqu'à l'expiration de son délai."),
    ("preferences_raise_on_prompt", "Mettre la fenêtre au premier plan"),
    ("preferences_raise_on_prompt_desc", "Affiche l'onglet Demandes et met la fenêtre au premier plan à la première demande d'une série. Désactivé, seul le badge de la barre latérale la compte. Quand l'icône pose les demandes dans leur propre fenêtre, celle-ci reste où elle est."),
    ("preferences_section_timeout", "Demandes sans réponse"),
    ("preferences_timeout_desc", "Réglé dans la configuration du démon, /etc/colony-firewall/daemon.toml, et affiché ici pour information."),
    ("preferences_timeout", "Sans réponse"),
    (
        "preferences_timeout_row_desc",
        "Une demande affichée dans cette application ou par l'icône. Une question sans réponse \
         sur une connexion entrante finit toujours par un refus.",
    ),
    ("preferences_timeout_value", "{verdict} après {secs} s"),
    ("preferences_no_ui", "Sans application ni icône lancée"),
    (
        "preferences_no_ui_row_desc",
        "Rien ne peut afficher la demande : le démon répond aussitôt. Une connexion entrante \
         pour laquelle il faudrait poser une question est refusée.",
    ),
    ("preferences_not_connected", "démon non connecté"),
    ("preferences_section_tray", "Façon de demander"),
    ("preferences_tray_desc", "C'est l'icône de notification qui pose les demandes : elle doit être lancée. Elle lit ce réglage à son démarrage : quittez-la depuis son menu et relancez-la pour appliquer un changement."),
    ("preferences_ask_with", "Afficher les demandes"),
    ("preferences_ask_window", "Dans leur propre fenêtre"),
    ("preferences_ask_notification", "En notifications du bureau"),
    ("preferences_ask_app", "Dans cette application seulement"),
    ("preferences_ask_window_desc", "Une petite fenêtre dans le coin de l'écran, qui ne prend jamais le clavier. Un bureau qui ne peut pas l'afficher, comme GNOME sous Wayland, reçoit une notification."),
    ("preferences_ask_notification_desc", "Chaque demande reçoit une notification avec des boutons pour y répondre, dessinée par le bureau."),
    ("preferences_ask_app_desc", "L'icône ne pose aucune demande. Application fermée, le démon applique aussitôt sa règle."),
    ("preferences_about_version", "Version"),
    ("preferences_about_version_desc", "Colony Firewall Control, cette application."),
    ("preferences_about_daemon", "Démon"),
    ("preferences_about_daemon_desc", "colony-firewalld, joint par le socket de contrôle ci-dessous."),
    ("preferences_about_daemon_value", "connecté, {version}"),
    ("preferences_about_changes", "Modifications depuis cette application"),
    ("preferences_about_official", "autorisées"),
    ("preferences_about_official_desc", "C'est l'application installée : le démon accepte ses modifications, après un mot de passe administrateur quand il en faut un."),
    ("preferences_about_read_only", "lecture seule"),
    ("preferences_about_read_only_desc", "Ce n'est pas /usr/bin/colony-firewall installé : le démon montre tout à cette copie mais refuse ses modifications."),
    ("preferences_about_file", "Fichier des préférences"),
    ("preferences_about_socket", "Socket de contrôle"),
    ("log_save_preferences_failed", "échec de l'enregistrement des préférences : {error}"),
];
