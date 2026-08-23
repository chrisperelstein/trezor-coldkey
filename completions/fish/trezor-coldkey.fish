set -l coldkey_commands init local-subkey gpg forget-subkey forget-key sync

complete -c trezor-coldkey -f
complete -c trezor-coldkey -n "not __fish_seen_subcommand_from $coldkey_commands" \
    -s h -l help -d 'Show help and exit'
complete -c trezor-coldkey -n "not __fish_seen_subcommand_from $coldkey_commands" \
    -l version -d 'Show version and exit'
complete -c trezor-coldkey -n "not __fish_seen_subcommand_from $coldkey_commands" \
    -l homedir -r -F -d 'Trezor administration home'
complete -c trezor-coldkey -n "not __fish_seen_subcommand_from $coldkey_commands" \
    -l local-gnupghome -r -F -d 'Regular GnuPG home'

complete -c trezor-coldkey -n "not __fish_seen_subcommand_from $coldkey_commands" \
    -a init -d 'Create the Trezor primary and encryption subkey'
complete -c trezor-coldkey -n "not __fish_seen_subcommand_from $coldkey_commands" \
    -a local-subkey -d 'Create an ordinary daily subkey'
complete -c trezor-coldkey -n "not __fish_seen_subcommand_from $coldkey_commands" \
    -a gpg -d 'Run GnuPG against the Trezor home'
complete -c trezor-coldkey -n "not __fish_seen_subcommand_from $coldkey_commands" \
    -a forget-subkey -d 'Remove a public subkey from the Trezor home'
complete -c trezor-coldkey -n "not __fish_seen_subcommand_from $coldkey_commands" \
    -a forget-key -d 'Remove a public certificate from the Trezor home'
complete -c trezor-coldkey -n "not __fish_seen_subcommand_from $coldkey_commands" \
    -a sync -d 'Merge one public certificate between both homes'

complete -c trezor-coldkey -n '__fish_seen_subcommand_from init' \
    -s h -l help -d 'Show help and exit'
complete -c trezor-coldkey -n '__fish_seen_subcommand_from init' \
    -l time -r -d 'Positive Unix creation timestamp'
complete -c trezor-coldkey -n '__fish_seen_subcommand_from init' \
    -l curve -r -d 'Primary-key curve'

complete -c trezor-coldkey -n '__fish_seen_subcommand_from local-subkey' \
    -s h -l help -d 'Show help and exit'
complete -c trezor-coldkey -n '__fish_seen_subcommand_from local-subkey' \
    -l usage -r -a 'sign encrypt auth' -d 'Subkey capability'
complete -c trezor-coldkey -n '__fish_seen_subcommand_from local-subkey' \
    -l algorithm -r -d 'GnuPG key algorithm'
complete -c trezor-coldkey -n '__fish_seen_subcommand_from local-subkey' \
    -l expire -r -d 'Subkey lifetime'
complete -c trezor-coldkey -n '__fish_seen_subcommand_from local-subkey' \
    -l pinentry-program -r -F -d 'Pinentry executable'

for command in forget-subkey forget-key sync
    complete -c trezor-coldkey -n "__fish_seen_subcommand_from $command" \
        -s h -l help -d 'Show help and exit'
end
