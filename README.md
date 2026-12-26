# touchy

`touchy` is a native macOS drop-in replacement for `ssh-askpass`, GnuPG `pinentry`, and tools like `yknotify` for a better experience working with your YubiKey or other FIDO2/OpenPGP security key.

<div align="center">
  <img src="touchy-demo.webp" alt="Touchy Demo" width="600" />
</div>

### Features

- **Be notified when your touch is required.** Whenever your key needs a physical touch, the menu bar icon twinkles and a macOS notification pops up.
- **PIN entry and caching.** Unlock FIDO2 SSH keys with your PIN in a native macOS prompt, and optionally have it cached to minimize repetitive entry.
- **Multi-key support.** Aliasing and choosing your key at prompt-time is supported through the built-in configuration.
- **GnuPG pinentry/gpg-entry support.** Use the same familiar flow for GnuPG/gpg-agent; sign commits and decrypt files with the same native macOS prompt.

## Getting started

### Installation

Install touchy via the Homebrew cask.

```sh
brew install --cask rubyroobs/tap/touchy
```

### Shell Configuration

To complete setup, set `SSH_ASKPASS` to use touchy and `SSH_ASKPASS_REQUIRE` to `prefer` to use the touchy modal to enter your security key PIN.

For `zsh` (the default macOS shell), add these lines to your `~/.zshrc`:

```sh
export SSH_ASKPASS="#{HOMEBREW_PREFIX}/bin/touchy-askpass"
export SSH_ASKPASS_REQUIRE=prefer
```

If you use `gpg`, set your `gpg-agent` to use touchy as your `pinentry-program` in ~/.gnupg/gpg-agent.conf:

```sh
pinentry-program #{HOMEBREW_PREFIX}/bin/touchy-pinentry
```

Then reload it with:

```sh
gpgconf --kill gpg-agent
```

### First run

Run `touchy.app` from your applications and verify it's running in your menu bar. For the best experience, it's recommended to enable "Launch at login" through this menu too.

## Usage

Once `touchy` is configured and running, simply use `ssh` and `gpg` as you would usually.

`touchy` is highly customizable through the `/.config/touchy/config.toml` config file. Open it in your favorite editor through the "Open config.toml" option.

The default configuration file serves as useful documentation for configuring `touchy` - you can find the [current default `config.toml` here](Sources/TouchyCore/Resources/default-config.toml).

## Development

touchy uses `mise` and `hk` to manage build tasks and git hooks. Use these commands to get started:

```sh
mise install
mise run hooks:install
mise run test
mise run lint
```
