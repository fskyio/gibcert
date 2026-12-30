// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 FSKY <development@fsky.io>
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package main

import (
	"fmt"
	"os"
	"sort"

	"gitfield.org/fsky/gibcert/internal/config"
	"gitfield.org/fsky/gibcert/internal/paths"
	"gitfield.org/fsky/gibcert/internal/storage"
)

const completionUsage = `usage: gibcert completion <shell>

generate shell completion scripts

shells: bash, zsh, fish

to enable bash completions (add to ~/.bashrc):
  source <(gibcert completion bash)

to enable zsh completions (add to ~/.zshrc):
  source <(gibcert completion zsh)

to enable fish completions:
  gibcert completion fish > ~/.config/fish/completions/gibcert.fish
`

const bashCompletion = `# bash completion for gibcert
_gibcert() {
    local cur prev words cword
    _init_completion 2>/dev/null || {
        cur="${COMP_WORDS[COMP_CWORD]}"
        prev="${COMP_WORDS[COMP_CWORD-1]}"
        words=("${COMP_WORDS[@]}")
        cword=$COMP_CWORD
    }

    local commands="help version check plan apply issue renew account ca dns-persist tlsa ech deploy host revoke delete rename prune list show import completion"

    if [[ $cword -eq 1 ]]; then
        COMPREPLY=($(compgen -W "$commands" -- "$cur"))
        return
    fi

    case ${words[1]} in
    check)
        COMPREPLY=($(compgen -W "--no-preflight" -- "$cur"))
        ;;
    plan)
        COMPREPLY=($(compgen -W "--no-deploy" -- "$cur"))
        ;;
    apply)
        COMPREPLY=($(compgen -W "--yes --no-deploy" -- "$cur"))
        ;;
    renew)
        COMPREPLY=($(compgen -W "--max-jitter --no-jitter --no-deploy --verbose" -- "$cur"))
        ;;
    show)
        COMPREPLY=($(compgen -W "$(gibcert __complete certs 2>/dev/null)" -- "$cur"))
        ;;
    issue|delete)
        COMPREPLY=($(compgen -W "$(gibcert __complete certs 2>/dev/null)" -- "$cur"))
        ;;
    revoke)
        if [[ $prev == --reason ]]; then
            COMPREPLY=($(compgen -W "unspecified key-compromise ca-compromise affiliation-changed superseded cessation-of-operation certificate-hold privilege-withdrawn aa-compromise" -- "$cur"))
        elif [[ $prev == --ca ]]; then
            COMPREPLY=($(compgen -W "$(gibcert __complete cas 2>/dev/null)" -- "$cur"))
        elif [[ $cur == -* ]]; then
            COMPREPLY=($(compgen -W "--reason --reissue --cert-key --ca --directory --yes" -- "$cur"))
        else
            COMPREPLY=($(compgen -W "$(gibcert __complete certs 2>/dev/null)" -- "$cur"))
        fi
        ;;
    deploy)
        if [[ $prev == --host ]]; then
            COMPREPLY=($(compgen -W "$(gibcert __complete hosts 2>/dev/null)" -- "$cur"))
        elif [[ $cur == -* ]]; then
            COMPREPLY=($(compgen -W "--all --host --recheck --verbose" -- "$cur"))
        else
            COMPREPLY=($(compgen -W "$(gibcert __complete certs 2>/dev/null)" -- "$cur"))
        fi
        ;;
    host)
        case $cword in
        2) COMPREPLY=($(compgen -W "test" -- "$cur")) ;;
        *) COMPREPLY=($(compgen -W "$(gibcert __complete hosts 2>/dev/null)" -- "$cur")) ;;
        esac
        ;;
    rename)
        case $cword in
        2) COMPREPLY=($(compgen -W "$(gibcert __complete certs 2>/dev/null)" -- "$cur")) ;;
        esac
        ;;
    prune)
        COMPREPLY=($(compgen -W "--certs --ech --accounts --cas --account-keys --include-valid --deactivate --except --dry-run --yes" -- "$cur"))
        ;;
    account)
        case $cword in
        2) COMPREPLY=($(compgen -W "list show rotate-key deactivate" -- "$cur")) ;;
        *)
            if [[ ${words[2]} == "deactivate" && $cur == -* ]]; then
                COMPREPLY=($(compgen -W "--yes" -- "$cur"))
            elif [[ ${words[2]} == @(show|rotate-key|deactivate) ]]; then
                COMPREPLY=($(compgen -W "$(gibcert __complete accounts 2>/dev/null)" -- "$cur"))
            fi
            ;;
        esac
        ;;
    ca)
        case $cword in
        2) COMPREPLY=($(compgen -W "list show export" -- "$cur")) ;;
        *)
            if [[ ${words[2]} == "export" && $cur == -* ]]; then
                COMPREPLY=($(compgen -W "--der" -- "$cur"))
            elif [[ ${words[2]} != "list" ]]; then
                COMPREPLY=($(compgen -W "$(gibcert __complete cas 2>/dev/null)" -- "$cur"))
            fi
            ;;
        esac
        ;;
    dns-persist)
        case $cword in
        2) COMPREPLY=($(compgen -W "install check" -- "$cur")) ;;
        3) COMPREPLY=($(compgen -W "$(gibcert __complete certs 2>/dev/null)" -- "$cur")) ;;
        esac
        ;;
    tlsa)
        case $cword in
        2) COMPREPLY=($(compgen -W "reconcile" -- "$cur")) ;;
        *)
            if [[ $cur == -* ]]; then
                COMPREPLY=($(compgen -W "--all" -- "$cur"))
            else
                COMPREPLY=($(compgen -W "$(gibcert __complete certs 2>/dev/null)" -- "$cur"))
            fi
            ;;
        esac
        ;;
    ech)
        case $cword in
        2) COMPREPLY=($(compgen -W "list show reconcile rotate deploy export" -- "$cur")) ;;
        *)
            case ${words[2]} in
            show)
                COMPREPLY=($(compgen -W "$(gibcert __complete echs 2>/dev/null)" -- "$cur"))
                ;;
            reconcile)
                if [[ $cur == -* ]]; then
                    COMPREPLY=($(compgen -W "--all --no-deploy" -- "$cur"))
                else
                    COMPREPLY=($(compgen -W "$(gibcert __complete echs 2>/dev/null)" -- "$cur"))
                fi
                ;;
            rotate)
                if [[ $cur == -* ]]; then
                    COMPREPLY=($(compgen -W "--force --purge-retiring" -- "$cur"))
                else
                    COMPREPLY=($(compgen -W "$(gibcert __complete echs 2>/dev/null)" -- "$cur"))
                fi
                ;;
            deploy)
                if [[ $prev == --host ]]; then
                    COMPREPLY=($(compgen -W "$(gibcert __complete hosts 2>/dev/null)" -- "$cur"))
                elif [[ $cur == -* ]]; then
                    COMPREPLY=($(compgen -W "--all --host --recheck --verbose" -- "$cur"))
                else
                    COMPREPLY=($(compgen -W "$(gibcert __complete echs 2>/dev/null)" -- "$cur"))
                fi
                ;;
            export)
                if [[ $prev == --format ]]; then
                    COMPREPLY=($(compgen -W "b64 pem raw rdata" -- "$cur"))
                elif [[ $cur == -* ]]; then
                    COMPREPLY=($(compgen -W "--format" -- "$cur"))
                else
                    COMPREPLY=($(compgen -W "$(gibcert __complete echs 2>/dev/null)" -- "$cur"))
                fi
                ;;
            esac
            ;;
        esac
        ;;
    import)
        local client_flags="--accounts --certs --only --except --map --name --ca --directory --verify --proxy --print-config --dry-run --force"
        case $cword in
        2)
            if [[ $cur == -* ]]; then
                COMPREPLY=($(compgen -W "$client_flags" -- "$cur"))
            else
                COMPREPLY=($(compgen -W "auto acme.sh caddy certbot dehydrated lego uacme account cert pem" -- "$cur"))
                COMPREPLY+=($(compgen -d -- "$cur"))
            fi
            ;;
        *)
            case ${words[2]} in
            auto|acme.sh|caddy|certbot|dehydrated|lego|uacme|-*)
                if [[ $prev == --ca ]]; then
                    COMPREPLY=($(compgen -W "$(gibcert __complete cas 2>/dev/null)" -- "$cur"))
                elif [[ $cur == -* ]]; then
                    COMPREPLY=($(compgen -W "$client_flags" -- "$cur"))
                else
                    COMPREPLY=($(compgen -d -- "$cur"))
                fi
                ;;
            account)
                if [[ $prev == --ca ]]; then
                    COMPREPLY=($(compgen -W "$(gibcert __complete cas 2>/dev/null)" -- "$cur"))
                elif [[ $prev == --key ]]; then
                    COMPREPLY=($(compgen -f -- "$cur"))
                elif [[ $cur == -* ]]; then
                    COMPREPLY=($(compgen -W "--name --key --ca --directory --email --url --verify --proxy --print-config --dry-run --force" -- "$cur"))
                fi
                ;;
            cert|pem)
                if [[ $prev == --ca ]]; then
                    COMPREPLY=($(compgen -W "$(gibcert __complete cas 2>/dev/null)" -- "$cur"))
                elif [[ $prev == --account ]]; then
                    COMPREPLY=($(compgen -W "$(gibcert __complete accounts 2>/dev/null)" -- "$cur"))
                elif [[ $prev == @(--cert|--chain|--fullchain|--key) ]]; then
                    COMPREPLY=($(compgen -f -- "$cur"))
                elif [[ $cur == -* ]]; then
                    COMPREPLY=($(compgen -W "--name --cert --chain --fullchain --key --account --ca --directory --print-config --dry-run --force" -- "$cur"))
                fi
                ;;
            esac
            ;;
        esac
        ;;
    completion)
        COMPREPLY=($(compgen -W "bash zsh fish" -- "$cur"))
        ;;
    help)
        COMPREPLY=($(compgen -W "$commands" -- "$cur"))
        ;;
    esac
}
complete -F _gibcert gibcert
`

const zshCompletion = `#compdef gibcert
# zsh completion for gibcert

_gibcert() {
    local state line
    typeset -A opt_args

    _arguments \
        '(-c --config)'{-c,--config}'[path to config file]:config file:_files' \
        '--state-dir[path to state directory]:state dir:_files -/' \
        '--deploy-state-dir[path to deploy tracking state directory]:deploy state dir:_files -/' \
        '--log-format[log format]:format:(text json)' \
        '--syslog[also send logs to syslog]' \
        '1: :_gibcert_commands' \
        '*:: :->args'

    case $state in
    args)
        case $words[1] in
        check)
            _arguments '--no-preflight[skip host preflight checks (ownership, webroot, onion keys)]'
            ;;
        plan)
            _arguments '--no-deploy[omit deploy and hook actions]'
            ;;
        issue)
            _arguments \
                '--new-key[force certificate key rotation]' \
                '1: :_gibcert_certs'
            ;;
        apply)
            _arguments \
                '--yes[approve externally visible actions]' \
                '--no-deploy[reconcile canonical state without deploying or reloading]'
            ;;
		renew)
			_arguments \
				'--max-jitter[sleep up to duration before each renewal]:duration' \
				'--no-jitter[disable renewal jitter]' \
				'--no-deploy[renew canonical state without deploying or reloading]' \
				'--verbose[print renewal and deployment activity]'
			;;
		account)
			_arguments '1: :_gibcert_account_subcmds' '*:: :->accountargs'
			case $state in
			accountargs)
				case $words[1] in
				show)
					_arguments '1: :_gibcert_accounts'
					;;
				rotate-key)
					_arguments '1: :_gibcert_accounts'
					;;
				deactivate)
					_arguments \
						'--yes[approve deactivation non-interactively]' \
						'1: :_gibcert_accounts'
					;;
				esac
				;;
			esac
			;;
		show)
			_arguments '1: :_gibcert_certs'
			;;
		deploy)
			_arguments \
				'--all[deploy all configured certificates and ECH blocks]' \
				'--host[only deploy to this host]:host:_gibcert_hosts' \
				'--recheck[with --all, contact every remote host even when records are current]' \
				'--verbose[print up-to-date targets and reload commands]' \
				'1: :_gibcert_certs'
			;;
		host)
			_arguments '1: :_gibcert_host_subcmds' '*:: :->hostargs'
			case $state in
			hostargs)
				case $words[1] in
				test)
					_arguments '*: :_gibcert_hosts'
					;;
				esac
				;;
			esac
			;;
        revoke)
            _arguments \
                '--reason[revocation reason]:reason:(unspecified key-compromise ca-compromise affiliation-changed superseded cessation-of-operation certificate-hold privilege-withdrawn aa-compromise)' \
                '--reissue[issue and deploy a replacement]' \
                '--cert-key[sign with the certificate key instead of the ACME account]' \
                '--ca[with --cert-key, ACME CA profile that issued the certificate]:ca:_gibcert_cas' \
                '--directory[with --cert-key, ACME directory that issued the certificate]:url' \
                '--yes[approve revocation]' \
                '1: :_gibcert_certs'
            ;;
        delete)
            _arguments \
                '--undeploy[remove last deployed files when content still matches]' \
                '--revoke[revoke before deleting local state]' \
                '--reason[revocation reason]:reason:(unspecified key-compromise ca-compromise affiliation-changed superseded cessation-of-operation certificate-hold privilege-withdrawn aa-compromise)' \
                '--yes[approve deletion]' \
                '1: :_gibcert_certs'
            ;;
        rename)
            _arguments \
                '1:old name:_gibcert_certs' \
                '2:new name'
            ;;
        prune)
            _arguments \
                '--certs[prune orphan certs that are expired, revoked, or unreadable]' \
                '--ech[prune orphan ECH state]' \
                '--accounts[prune accounts nothing uses]' \
                '--cas[prune local CAs nothing uses]' \
                '--account-keys[prune superseded account key archives]' \
                '--include-valid[with --certs, also prune orphan certs that are still valid]' \
                '--deactivate[with --accounts, deactivate accounts at their CA before removing them]' \
                '*--except[keep this item, as printed by --dry-run]:item' \
                '--dry-run[print what would be pruned without removing anything]' \
                '--yes[approve removal non-interactively]'
            ;;
        ca)
            _arguments '1: :_gibcert_ca_subcmds' '*:: :->caargs'
            case $state in
            caargs)
                case $words[1] in
                show)
                    _arguments '1: :_gibcert_cas'
                    ;;
                export)
                    _arguments '--der[output DER instead of PEM]' '1: :_gibcert_cas'
                    ;;
                esac
                ;;
            esac
            ;;
        dns-persist)
            _arguments '1: :_gibcert_dns_persist_subcmds' '*:: :->dpargs'
            case $state in
            dpargs)
                case $words[1] in
                install)
                    _arguments \
                        '--print[print the record without writing it]' \
                        '1: :_gibcert_certs'
                    ;;
                check)
                    _arguments '1: :_gibcert_certs'
                    ;;
                esac
                ;;
            esac
            ;;
        tlsa)
            _arguments '1: :_gibcert_tlsa_subcmds' '*:: :->tlsaargs'
            case $state in
            tlsaargs)
                case $words[1] in
                reconcile)
                    _arguments \
                        '--all[reconcile every certificate with a tlsa block]' \
                        '*: :_gibcert_certs'
                    ;;
                esac
                ;;
            esac
            ;;
        ech)
            _arguments '1: :_gibcert_ech_subcmds' '*:: :->echargs'
            case $state in
            echargs)
                case $words[1] in
                show)
                    _arguments '1: :_gibcert_echs'
                    ;;
                reconcile)
                    _arguments \
                        '--all[reconcile every configured ech block]' \
                        '--no-deploy[stage keys and reconcile DNS without deploying or reloading]' \
                        '*: :_gibcert_echs'
                    ;;
                rotate)
                    _arguments \
                        '--force[discard any pending staged key and force rotation]' \
                        '--purge-retiring[immediately drop retiring and previous keys]' \
                        '1: :_gibcert_echs'
                    ;;
                deploy)
                    _arguments \
                        '--all[deploy all configured ech blocks]' \
                        '--host[only deploy to this host]:host:_gibcert_hosts' \
                        '--recheck[with --all, contact every remote host even when records are current]' \
                        '--verbose[print up-to-date targets and reload commands]' \
                        '1: :_gibcert_echs'
                    ;;
                export)
                    _arguments \
                        '--format[output format]:format:(b64 pem raw rdata)' \
                        '1: :_gibcert_echs'
                    ;;
                esac
                ;;
            esac
            ;;
        import)
            _arguments '1: :_gibcert_import_sources' '*:: :->importargs'
            case $state in
            importargs)
                case $words[1] in
                auto|acme.sh|caddy|certbot|dehydrated|lego|uacme)
                    _arguments \
                        '--accounts[import only ACME accounts]' \
                        '--certs[import only certificates]' \
                        '*--only[import only this item]:item' \
                        '*--except[skip this item]:item' \
                        '*--map[rename discovered item as SRC=DST]:mapping' \
                        '--name[store a single selected item under this name]:name' \
                        '--ca[fallback ACME CA profile]:ca:_gibcert_cas' \
                        '--directory[fallback ACME directory URL]:url' \
                        '--verify[verify accounts at their CA and recover missing URLs]' \
                        '--proxy[proxy URL for --verify]:url' \
                        '--print-config[print starter gibcert.scfg blocks to stdout]' \
                        '--dry-run[print what would be imported without writing]' \
                        '--force[overwrite existing canonical state]' \
                        '1:path:_files -/'
                    ;;
                account)
                    _arguments \
                        '--name[store imported account under this name]:name' \
                        '--key[account private key (PEM or JWK JSON)]:file:_files' \
                        '--ca[ACME CA profile]:ca:_gibcert_cas' \
                        '--directory[ACME directory URL]:url' \
                        '--email[ACME account contact email]:email' \
                        '--url[ACME account registration URL]:url' \
                        '--verify[verify account at its CA and recover missing URL/email]' \
                        '--proxy[proxy URL for --verify]:url' \
                        '--print-config[print starter gibcert.scfg block to stdout]' \
                        '--dry-run[print what would be imported without writing]' \
                        '--force[overwrite existing canonical state]'
                    ;;
                cert|pem)
                    _arguments \
                        '--name[store imported certificate under this name]:name' \
                        '--cert[leaf certificate PEM]:file:_files' \
                        '--chain[chain certificate PEM]:file:_files' \
                        '--fullchain[fullchain PEM]:file:_files' \
                        '--key[private key PEM]:file:_files' \
                        '--account[associate metadata with this account]:account:_gibcert_accounts' \
                        '--ca[ACME CA profile]:ca:_gibcert_cas' \
                        '--directory[ACME directory URL]:url' \
                        '--print-config[print starter gibcert.scfg block to stdout]' \
                        '--dry-run[print what would be imported without writing]' \
                        '--force[overwrite existing canonical state]'
                    ;;
                esac
                ;;
            esac
            ;;
        completion)
            _arguments '1: :(bash zsh fish)'
            ;;
        help)
            _arguments '1: :_gibcert_commands'
            ;;
        esac
        ;;
    esac
}

_gibcert_commands() {
    local -a commands
    commands=(
        'help:show usage'
        'version:print build version information'
        'check:parse and validate the config'
        'plan:show what apply would change'
        'apply:reconcile state with config'
        'issue:issue one certificate'
        'renew:renew due certificates and reconcile deployments'
        'account:manage ACME accounts'
        'ca:list, show, or export CA profiles'
        'dns-persist:manage dns-persist-01 standing records'
        'tlsa:manage DANE TLSA records'
        'ech:manage TLS Encrypted Client Hello (ECH) keys'
        'deploy:deploy stored certificate material to configured targets'
        'host:manage and test remote deploy hosts'
        'revoke:revoke a stored certificate at the CA'
        'delete:remove local certificate state, optionally undeploying'
        'rename:rename stored certificate state'
        'prune:remove stale local state'
        'list:list configured certificates and local status'
        'show:show certificate config and local status'
        'import:import accounts and certificates from another client or files'
        'completion:generate shell completion scripts'
    )
    _describe 'command' commands
}

_gibcert_certs() {
    local -a certs
    certs=(${(f)"$(gibcert __complete certs 2>/dev/null)"})
    _describe 'certificate' certs
}

_gibcert_cas() {
    local -a cas
    cas=(${(f)"$(gibcert __complete cas 2>/dev/null)"})
    _describe 'CA' cas
}

_gibcert_accounts() {
    local -a accounts
    accounts=(${(f)"$(gibcert __complete accounts 2>/dev/null)"})
    _describe 'account' accounts
}

_gibcert_ca_subcmds() {
    local -a subcmds
    subcmds=('list:list CA profiles' 'show:show CA details' 'export:export CA certificate')
    _describe 'subcommand' subcmds
}

_gibcert_account_subcmds() {
    local -a subcmds
    subcmds=(
        'list:list configured and stored ACME accounts'
        'show:show ACME account details, key type, and thumbprint'
        'rotate-key:rotate an ACME account key'
        'deactivate:deactivate an ACME account at its CA'
    )
    _describe 'subcommand' subcmds
}

_gibcert_dns_persist_subcmds() {
    local -a subcmds
    subcmds=('install:install standing DNS record' 'check:check standing DNS record')
    _describe 'subcommand' subcmds
}

_gibcert_tlsa_subcmds() {
    local -a subcmds
    subcmds=('reconcile:reconcile stored certificate TLSA records')
    _describe 'subcommand' subcmds
}

_gibcert_ech_subcmds() {
    local -a subcmds
    subcmds=(
        'list:list configured ECH blocks and status'
        'show:show ECH config, keys, DNS, and deploy status'
        'reconcile:reconcile ECH keys, deployments, and DNS'
        'rotate:rotate an ECH key immediately'
        'deploy:deploy stored ECH material to configured targets'
        'export:export active ECHConfigList'
    )
    _describe 'subcommand' subcmds
}

_gibcert_echs() {
    local -a echs
    echs=(${(f)"$(gibcert __complete echs 2>/dev/null)"})
    _describe 'ech' echs
}

_gibcert_host_subcmds() {
    local -a subcmds
    subcmds=('test:check SSH access and deploy permissions on remote hosts')
    _describe 'subcommand' subcmds
}

_gibcert_hosts() {
    local -a hosts
    hosts=(${(f)"$(gibcert __complete hosts 2>/dev/null)"})
    _describe 'host' hosts
}

_gibcert_import_sources() {
    local -a sources
    sources=(
        'auto:auto-detect ACME client directory'
        'acme.sh:import accounts and certificates from acme.sh'
        'caddy:import accounts and certificates from Caddy/CertMagic'
        'certbot:import accounts and certificates from Certbot'
        'dehydrated:import accounts and certificates from dehydrated'
        'lego:import accounts and certificates from lego'
        'uacme:import account and certificates from uacme'
        'account:import an ACME account private key (PEM or JWK)'
        'cert:import explicit PEM certificate files'
        'pem:import explicit PEM certificate files'
    )
    _describe 'source' sources
    _files -/
}

_gibcert
`

const fishCompletion = `# fish completion for gibcert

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
`

func cmdCompletion(args []string) int {
	if len(args) != 1 {
		fmt.Fprint(os.Stderr, completionUsage)
		return 2
	}
	switch args[0] {
	case "bash":
		fmt.Print(bashCompletion)
	case "zsh":
		fmt.Print(zshCompletion)
	case "fish":
		fmt.Print(fishCompletion)
	default:
		fmt.Fprintf(os.Stderr, "gibcert: unknown shell %q (supported: bash, zsh, fish)\n", args[0])
		return 2
	}
	return 0
}

func cmdInternalComplete(p *paths.Paths, args []string) int {
	if len(args) == 0 {
		return 0
	}
	switch args[0] {
	case "hosts":
		cfg, err := config.Load(p.Config)
		if err != nil {
			return 0
		}
		for _, h := range cfg.Hosts {
			fmt.Println(h.Name)
		}
	case "certs":
		seen := make(map[string]struct{})
		cfg, _ := config.Load(p.Config)
		if cfg != nil {
			for _, cert := range cfg.Certificates {
				fmt.Println(cert.Name)
				seen[cert.Name] = struct{}{}
			}
		}
		store := storage.New(p.State)
		if storageNames, err := store.ListCertNames(); err == nil {
			for _, name := range storageNames {
				if _, ok := seen[name]; !ok {
					fmt.Println(name)
				}
			}
		}
	case "echs":
		seen := make(map[string]struct{})
		cfg, _ := config.Load(p.Config)
		if cfg != nil {
			for _, e := range cfg.ECHs {
				fmt.Println(e.Name)
				seen[e.Name] = struct{}{}
			}
		}
		store := storage.New(p.State)
		if storageNames, err := store.ListECHNames(); err == nil {
			for _, name := range storageNames {
				if _, ok := seen[name]; !ok {
					fmt.Println(name)
				}
			}
		}
	case "cas":
		cfg, err := config.Load(p.Config)
		if err != nil {
			return 0
		}
		cas := config.CAProfiles(cfg.CAs)
		names := make([]string, 0, len(cas))
		for name := range cas {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			fmt.Println(name)
		}
	case "accounts":
		seen := map[string]bool{}
		var names []string
		cfg, _ := config.Load(p.Config)
		var userCAs []*config.CA
		if cfg != nil {
			userCAs = cfg.CAs
			for _, account := range cfg.Accounts {
				names = append(names, account.Name)
				seen[account.Name] = true
			}
		}
		for _, ca := range config.CAProfiles(userCAs) {
			if ca.Type != "" && ca.Type != "acme" {
				continue
			}
			name := config.ImplicitACMEAccountName(ca.Name)
			if !seen[name] {
				names = append(names, name)
				seen[name] = true
			}
		}
		if stored, err := storage.New(p.State).ListAccountNames(); err == nil {
			for _, name := range stored {
				if !seen[name] {
					names = append(names, name)
					seen[name] = true
				}
			}
		}
		sort.Strings(names)
		for _, name := range names {
			fmt.Println(name)
		}
	}
	return 0
}
