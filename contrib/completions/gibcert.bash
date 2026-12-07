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
    issue|revoke|delete)
        COMPREPLY=($(compgen -W "$(gibcert __complete certs 2>/dev/null)" -- "$cur"))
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
        2) COMPREPLY=($(compgen -W "rotate-key deactivate" -- "$cur")) ;;
        3) [[ ${words[2]} == @(rotate-key|deactivate) ]] && COMPREPLY=($(compgen -W "$(gibcert __complete accounts 2>/dev/null)" -- "$cur")) ;;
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
        case $cword in
        2) COMPREPLY=($(compgen -W "acme.sh certbot dehydrated lego pem" -- "$cur")) ;;
        *) [[ ${words[2]} == @(acme.sh|certbot|dehydrated|lego) ]] && COMPREPLY=($(compgen -d -- "$cur")) ;;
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
