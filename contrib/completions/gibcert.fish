# fish completion for gibcert

function __gibcert_no_subcommand
    set -l commands help version check plan apply issue renew account ca dns-persist tlsa ech deploy host revoke delete rename prune list show import completion
    not __fish_seen_subcommand_from $commands
end

function __gibcert_certs
    gibcert __complete certs 2>/dev/null
end

function __gibcert_echs
    gibcert __complete echs 2>/dev/null
end

function __gibcert_hosts
    gibcert __complete hosts 2>/dev/null
end

function __gibcert_cas
    gibcert __complete cas 2>/dev/null
end

# disable file completion by default
complete -c gibcert -f

# global flags
complete -c gibcert -l config -s c -d 'path to config file' -r
complete -c gibcert -l state-dir -d 'path to state directory' -r
complete -c gibcert -l deploy-state-dir -d 'path to deploy tracking state directory' -r
complete -c gibcert -l log-format -d 'log format' -a 'text json' -r
complete -c gibcert -l syslog -d 'also send logs to syslog'

# top-level commands
complete -c gibcert -n __gibcert_no_subcommand -a help -d 'show usage'
complete -c gibcert -n __gibcert_no_subcommand -a version -d 'print build version information'
complete -c gibcert -n __gibcert_no_subcommand -a check -d 'parse and validate the config'
complete -c gibcert -n __gibcert_no_subcommand -a plan -d 'show what apply would change'
complete -c gibcert -n __gibcert_no_subcommand -a apply -d 'reconcile state with config'
complete -c gibcert -n __gibcert_no_subcommand -a issue -d 'issue one certificate'
complete -c gibcert -n __gibcert_no_subcommand -a renew -d 'renew due certificates and reconcile deployments'
complete -c gibcert -n __gibcert_no_subcommand -a account -d 'manage ACME accounts'
complete -c gibcert -n __gibcert_no_subcommand -a ca -d 'list, show, or export CA profiles'
complete -c gibcert -n __gibcert_no_subcommand -a dns-persist -d 'manage dns-persist-01 standing records'
complete -c gibcert -n __gibcert_no_subcommand -a tlsa -d 'manage DANE TLSA records'
complete -c gibcert -n __gibcert_no_subcommand -a ech -d 'manage TLS Encrypted Client Hello (ECH) keys'
complete -c gibcert -n __gibcert_no_subcommand -a deploy -d 'deploy stored certificate material'
complete -c gibcert -n __gibcert_no_subcommand -a host -d 'manage and test remote deploy hosts'
complete -c gibcert -n __gibcert_no_subcommand -a revoke -d 'revoke a stored certificate at the CA'
complete -c gibcert -n __gibcert_no_subcommand -a delete -d 'remove local certificate state'
complete -c gibcert -n __gibcert_no_subcommand -a rename -d 'rename stored certificate state'
complete -c gibcert -n __gibcert_no_subcommand -a prune -d 'remove stale local state'
complete -c gibcert -n __gibcert_no_subcommand -a list -d 'list configured certificates and local status'
complete -c gibcert -n __gibcert_no_subcommand -a show -d 'show certificate config and local status'
complete -c gibcert -n __gibcert_no_subcommand -a import -d 'import accounts and certificates from another client or files'
complete -c gibcert -n __gibcert_no_subcommand -a completion -d 'generate shell completion scripts'

# check flags
complete -c gibcert -n '__fish_seen_subcommand_from check' -l no-preflight -d 'skip host preflight checks'

# plan flags
complete -c gibcert -n '__fish_seen_subcommand_from plan' -l no-deploy -d 'omit deploy and hook actions'

# apply flags
complete -c gibcert -n '__fish_seen_subcommand_from apply' -l yes -d 'approve externally visible actions'
complete -c gibcert -n '__fish_seen_subcommand_from apply' -l no-deploy -d 'reconcile canonical state without deploying or reloading'

# issue flags and cert arg
complete -c gibcert -n '__fish_seen_subcommand_from issue' -l new-key -d 'force certificate key rotation'
complete -c gibcert -n '__fish_seen_subcommand_from issue' -a '(__gibcert_certs)'

# renew flags
complete -c gibcert -n '__fish_seen_subcommand_from renew' -l max-jitter -d 'sleep up to duration before each renewal' -r
complete -c gibcert -n '__fish_seen_subcommand_from renew' -l no-jitter -d 'disable renewal jitter'
complete -c gibcert -n '__fish_seen_subcommand_from renew' -l no-deploy -d 'renew canonical state without deploying or reloading'
complete -c gibcert -n '__fish_seen_subcommand_from renew' -l verbose -d 'print renewal and deployment activity'

# account subcommands and account name arg
complete -c gibcert -n '__fish_seen_subcommand_from account; and not __fish_seen_subcommand_from list show rotate-key deactivate' -a list -d 'list configured and stored ACME accounts'
complete -c gibcert -n '__fish_seen_subcommand_from account; and not __fish_seen_subcommand_from list show rotate-key deactivate' -a show -d 'show ACME account details, key type, and thumbprint'
complete -c gibcert -n '__fish_seen_subcommand_from account; and not __fish_seen_subcommand_from list show rotate-key deactivate' -a rotate-key -d 'rotate an ACME account key'
complete -c gibcert -n '__fish_seen_subcommand_from account; and not __fish_seen_subcommand_from list show rotate-key deactivate' -a deactivate -d 'deactivate an ACME account at its CA'
complete -c gibcert -n '__fish_seen_subcommand_from account; and __fish_seen_subcommand_from deactivate' -l yes -d 'approve deactivation non-interactively'
complete -c gibcert -n '__fish_seen_subcommand_from account; and __fish_seen_subcommand_from show rotate-key deactivate' -a '(gibcert __complete accounts 2>/dev/null)'

# ca subcommands and CA name arg
complete -c gibcert -n '__fish_seen_subcommand_from ca; and not __fish_seen_subcommand_from list show export' -a list -d 'list CA profiles'
complete -c gibcert -n '__fish_seen_subcommand_from ca; and not __fish_seen_subcommand_from list show export' -a show -d 'show CA details'
complete -c gibcert -n '__fish_seen_subcommand_from ca; and not __fish_seen_subcommand_from list show export' -a export -d 'export CA certificate'
complete -c gibcert -n '__fish_seen_subcommand_from ca; and __fish_seen_subcommand_from export' -l der -d 'output DER instead of PEM'
complete -c gibcert -n '__fish_seen_subcommand_from ca; and __fish_seen_subcommand_from show export' -a '(__gibcert_cas)'

# dns-persist subcommands and cert arg
complete -c gibcert -n '__fish_seen_subcommand_from dns-persist; and not __fish_seen_subcommand_from install check' -a install -d 'install standing DNS record'
complete -c gibcert -n '__fish_seen_subcommand_from dns-persist; and not __fish_seen_subcommand_from install check' -a check -d 'check standing DNS record'
complete -c gibcert -n '__fish_seen_subcommand_from dns-persist; and __fish_seen_subcommand_from install' -l print -d 'print the record without writing it'
complete -c gibcert -n '__fish_seen_subcommand_from dns-persist; and __fish_seen_subcommand_from install check' -a '(__gibcert_certs)'

# tlsa subcommands and cert arg
complete -c gibcert -n '__fish_seen_subcommand_from tlsa; and not __fish_seen_subcommand_from reconcile' -a reconcile -d 'reconcile stored certificate TLSA records'
complete -c gibcert -n '__fish_seen_subcommand_from tlsa; and __fish_seen_subcommand_from reconcile' -l all -d 'reconcile every certificate with a tlsa block'
complete -c gibcert -n '__fish_seen_subcommand_from tlsa; and __fish_seen_subcommand_from reconcile' -a '(__gibcert_certs)'

# ech subcommands and ech arg
complete -c gibcert -n '__fish_seen_subcommand_from ech; and not __fish_seen_subcommand_from list show reconcile rotate deploy export' -a list -d 'list configured ECH blocks and status'
complete -c gibcert -n '__fish_seen_subcommand_from ech; and not __fish_seen_subcommand_from list show reconcile rotate deploy export' -a show -d 'show ECH config, keys, DNS, and deploy status'
complete -c gibcert -n '__fish_seen_subcommand_from ech; and not __fish_seen_subcommand_from list show reconcile rotate deploy export' -a reconcile -d 'reconcile ECH keys, deployments, and DNS'
complete -c gibcert -n '__fish_seen_subcommand_from ech; and not __fish_seen_subcommand_from list show reconcile rotate deploy export' -a rotate -d 'rotate an ECH key immediately'
complete -c gibcert -n '__fish_seen_subcommand_from ech; and not __fish_seen_subcommand_from list show reconcile rotate deploy export' -a deploy -d 'deploy stored ECH material'
complete -c gibcert -n '__fish_seen_subcommand_from ech; and not __fish_seen_subcommand_from list show reconcile rotate deploy export' -a export -d 'export active ECHConfigList'
complete -c gibcert -n '__fish_seen_subcommand_from ech; and __fish_seen_subcommand_from reconcile' -l all -d 'reconcile every configured ech block'
complete -c gibcert -n '__fish_seen_subcommand_from ech; and __fish_seen_subcommand_from reconcile' -l no-deploy -d 'stage keys and reconcile DNS without deploying or reloading'
complete -c gibcert -n '__fish_seen_subcommand_from ech; and __fish_seen_subcommand_from rotate' -l force -d 'discard any pending staged key and force rotation'
complete -c gibcert -n '__fish_seen_subcommand_from ech; and __fish_seen_subcommand_from rotate' -l purge-retiring -d 'immediately drop retiring and previous keys'
complete -c gibcert -n '__fish_seen_subcommand_from ech; and __fish_seen_subcommand_from deploy' -l all -d 'deploy all configured ech blocks'
complete -c gibcert -n '__fish_seen_subcommand_from ech; and __fish_seen_subcommand_from deploy' -l host -d 'only deploy to this host' -x -a '(__gibcert_hosts)'
complete -c gibcert -n '__fish_seen_subcommand_from ech; and __fish_seen_subcommand_from deploy' -l recheck -d 'with --all, contact every remote host even when records are current'
complete -c gibcert -n '__fish_seen_subcommand_from ech; and __fish_seen_subcommand_from deploy' -l verbose -d 'print up-to-date targets and reload commands'
complete -c gibcert -n '__fish_seen_subcommand_from ech; and __fish_seen_subcommand_from export' -l format -d 'output format' -x -a 'b64 pem raw rdata'
complete -c gibcert -n '__fish_seen_subcommand_from ech; and __fish_seen_subcommand_from show reconcile rotate deploy export' -a '(__gibcert_echs)'

# commands that take a cert name
complete -c gibcert -n '__fish_seen_subcommand_from show' -a '(__gibcert_certs)'

# deploy flags and cert arg
complete -c gibcert -n '__fish_seen_subcommand_from deploy' -l all -d 'deploy all configured certificates and ECH blocks'
complete -c gibcert -n '__fish_seen_subcommand_from deploy' -l host -d 'only deploy to this host' -x -a '(__gibcert_hosts)'
complete -c gibcert -n '__fish_seen_subcommand_from deploy' -l recheck -d 'with --all, contact every remote host even when records are current'
complete -c gibcert -n '__fish_seen_subcommand_from deploy' -l verbose -d 'print up-to-date targets and reload commands'
complete -c gibcert -n '__fish_seen_subcommand_from deploy' -a '(__gibcert_certs)'

# host subcommands and host name arg
complete -c gibcert -n '__fish_seen_subcommand_from host; and not __fish_seen_subcommand_from test' -a test -d 'check SSH access and deploy permissions on remote hosts'
complete -c gibcert -n '__fish_seen_subcommand_from host; and __fish_seen_subcommand_from test' -a '(__gibcert_hosts)'

# revoke flags and cert arg
complete -c gibcert -n '__fish_seen_subcommand_from revoke' -l reason -d 'revocation reason' -r
complete -c gibcert -n '__fish_seen_subcommand_from revoke' -l reissue -d 'issue and deploy a replacement'
complete -c gibcert -n '__fish_seen_subcommand_from revoke' -l cert-key -d 'sign with the certificate key instead of the ACME account'
complete -c gibcert -n '__fish_seen_subcommand_from revoke' -l ca -d 'with --cert-key, ACME CA profile that issued the certificate' -x -a '(__gibcert_cas)'
complete -c gibcert -n '__fish_seen_subcommand_from revoke' -l directory -d 'with --cert-key, ACME directory that issued the certificate' -r
complete -c gibcert -n '__fish_seen_subcommand_from revoke' -l yes -d 'approve revocation'
complete -c gibcert -n '__fish_seen_subcommand_from revoke' -a '(__gibcert_certs)'

# rename: old cert name arg
complete -c gibcert -n '__fish_seen_subcommand_from rename' -a '(__gibcert_certs)'

# delete flags and cert arg
complete -c gibcert -n '__fish_seen_subcommand_from delete' -l undeploy -d 'remove last deployed files when content still matches'
complete -c gibcert -n '__fish_seen_subcommand_from delete' -l revoke -d 'revoke before deleting local state'
complete -c gibcert -n '__fish_seen_subcommand_from delete' -l reason -d 'revocation reason' -r
complete -c gibcert -n '__fish_seen_subcommand_from delete' -l yes -d 'approve deletion'
complete -c gibcert -n '__fish_seen_subcommand_from delete' -a '(__gibcert_certs)'

# prune flags
complete -c gibcert -n '__fish_seen_subcommand_from prune' -l certs -d 'prune orphan certs that are expired, revoked, or unreadable'
complete -c gibcert -n '__fish_seen_subcommand_from prune' -l ech -d 'prune orphan ECH state'
complete -c gibcert -n '__fish_seen_subcommand_from prune' -l accounts -d 'prune accounts nothing uses'
complete -c gibcert -n '__fish_seen_subcommand_from prune' -l cas -d 'prune local CAs nothing uses'
complete -c gibcert -n '__fish_seen_subcommand_from prune' -l account-keys -d 'prune superseded account key archives'
complete -c gibcert -n '__fish_seen_subcommand_from prune' -l include-valid -d 'with --certs, also prune orphan certs that are still valid'
complete -c gibcert -n '__fish_seen_subcommand_from prune' -l deactivate -d 'with --accounts, deactivate accounts at their CA before removing them'
complete -c gibcert -n '__fish_seen_subcommand_from prune' -l except -d 'keep this item, as printed by --dry-run' -r
complete -c gibcert -n '__fish_seen_subcommand_from prune' -l dry-run -d 'print what would be pruned without removing anything'
complete -c gibcert -n '__fish_seen_subcommand_from prune' -l yes -d 'approve removal non-interactively'

# import source and path
complete -c gibcert -n '__fish_seen_subcommand_from import; and not __fish_seen_subcommand_from auto acme.sh caddy certbot dehydrated lego uacme account cert pem' -a 'auto' -d 'auto-detect ACME client directory'
complete -c gibcert -n '__fish_seen_subcommand_from import; and not __fish_seen_subcommand_from auto acme.sh caddy certbot dehydrated lego uacme account cert pem' -a 'acme.sh' -d 'import from acme.sh'
complete -c gibcert -n '__fish_seen_subcommand_from import; and not __fish_seen_subcommand_from auto acme.sh caddy certbot dehydrated lego uacme account cert pem' -a 'caddy' -d 'import from Caddy/CertMagic'
complete -c gibcert -n '__fish_seen_subcommand_from import; and not __fish_seen_subcommand_from auto acme.sh caddy certbot dehydrated lego uacme account cert pem' -a 'certbot' -d 'import from Certbot'
complete -c gibcert -n '__fish_seen_subcommand_from import; and not __fish_seen_subcommand_from auto acme.sh caddy certbot dehydrated lego uacme account cert pem' -a 'dehydrated' -d 'import from dehydrated'
complete -c gibcert -n '__fish_seen_subcommand_from import; and not __fish_seen_subcommand_from auto acme.sh caddy certbot dehydrated lego uacme account cert pem' -a 'lego' -d 'import from lego'
complete -c gibcert -n '__fish_seen_subcommand_from import; and not __fish_seen_subcommand_from auto acme.sh caddy certbot dehydrated lego uacme account cert pem' -a 'uacme' -d 'import from uacme'
complete -c gibcert -n '__fish_seen_subcommand_from import; and not __fish_seen_subcommand_from auto acme.sh caddy certbot dehydrated lego uacme account cert pem' -a 'account' -d 'import ACME account private key (PEM or JWK)'
complete -c gibcert -n '__fish_seen_subcommand_from import; and not __fish_seen_subcommand_from auto acme.sh caddy certbot dehydrated lego uacme account cert pem' -a 'cert' -d 'import explicit PEM certificate files'
complete -c gibcert -n '__fish_seen_subcommand_from import; and not __fish_seen_subcommand_from auto acme.sh caddy certbot dehydrated lego uacme account cert pem' -a 'pem' -d 'import explicit PEM certificate files'
complete -c gibcert -n '__fish_seen_subcommand_from import' -l dry-run -d 'print what would be imported without writing'
complete -c gibcert -n '__fish_seen_subcommand_from import' -l force -d 'overwrite existing canonical state'
complete -c gibcert -n '__fish_seen_subcommand_from import' -l print-config -d 'print starter gibcert.scfg blocks to stdout'
complete -c gibcert -n '__fish_seen_subcommand_from import' -l name -d 'store imported item under this name' -r
complete -c gibcert -n '__fish_seen_subcommand_from import' -l ca -d 'ACME CA profile name' -x -a '(__gibcert_cas)'
complete -c gibcert -n '__fish_seen_subcommand_from import' -l directory -d 'ACME directory URL' -r
complete -c gibcert -n '__fish_seen_subcommand_from import; and not __fish_seen_subcommand_from account cert pem' -l accounts -d 'import only ACME accounts'
complete -c gibcert -n '__fish_seen_subcommand_from import; and not __fish_seen_subcommand_from account cert pem' -l certs -d 'import only certificates'
complete -c gibcert -n '__fish_seen_subcommand_from import; and not __fish_seen_subcommand_from account cert pem' -l only -d 'import only this item' -r
complete -c gibcert -n '__fish_seen_subcommand_from import; and not __fish_seen_subcommand_from account cert pem' -l except -d 'skip this item' -r
complete -c gibcert -n '__fish_seen_subcommand_from import; and not __fish_seen_subcommand_from account cert pem' -l map -d 'rename discovered item as SRC=DST' -r
complete -c gibcert -n '__fish_seen_subcommand_from import; and not __fish_seen_subcommand_from cert pem' -l verify -d 'verify accounts at their CA and recover missing URLs'
complete -c gibcert -n '__fish_seen_subcommand_from import; and not __fish_seen_subcommand_from cert pem' -l proxy -d 'proxy URL for --verify' -r
complete -c gibcert -n '__fish_seen_subcommand_from import; and __fish_seen_subcommand_from account' -l key -d 'account private key (PEM or JWK JSON)' -r -F
complete -c gibcert -n '__fish_seen_subcommand_from import; and __fish_seen_subcommand_from account' -l email -d 'ACME account contact email' -r
complete -c gibcert -n '__fish_seen_subcommand_from import; and __fish_seen_subcommand_from account' -l url -d 'ACME account registration URL' -r
complete -c gibcert -n '__fish_seen_subcommand_from import; and __fish_seen_subcommand_from cert pem' -l cert -d 'leaf certificate PEM' -r -F
complete -c gibcert -n '__fish_seen_subcommand_from import; and __fish_seen_subcommand_from cert pem' -l chain -d 'chain certificate PEM' -r -F
complete -c gibcert -n '__fish_seen_subcommand_from import; and __fish_seen_subcommand_from cert pem' -l fullchain -d 'fullchain PEM' -r -F
complete -c gibcert -n '__fish_seen_subcommand_from import; and __fish_seen_subcommand_from cert pem' -l key -d 'private key PEM' -r -F
complete -c gibcert -n '__fish_seen_subcommand_from import; and __fish_seen_subcommand_from cert pem' -l account -d 'associate metadata with this account' -x -a '(gibcert __complete accounts 2>/dev/null)'
complete -c gibcert -n '__fish_seen_subcommand_from import; and not __fish_seen_subcommand_from account cert pem' -F

# completion shells
complete -c gibcert -n '__fish_seen_subcommand_from completion' -a 'bash zsh fish'

# help subcommands
complete -c gibcert -n '__fish_seen_subcommand_from help' -a 'help version check plan apply issue renew account ca dns-persist tlsa ech deploy host revoke delete rename prune list show import completion'
