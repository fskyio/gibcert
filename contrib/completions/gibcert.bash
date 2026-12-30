# bash completion for gibcert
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
