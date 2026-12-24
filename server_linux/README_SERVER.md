# NOXIS Server 2.1.0

A console-only Telegram bridge for NOXIS Messenger and Cloud.

| Platform | From a release | From source |
| --- | --- | --- |
| Windows x64 | Extract the ZIP and run `NOXIS-Server.exe` | Run `run_server_windows.ps1` in PowerShell |
| Linux x86_64 | Extract the tarball and run `./NOXIS-Server` | Run `bash run_server_linux.sh` |

The source launchers require Python 3.12 and install dependencies in a local virtual environment.

## First launch

1. Enter the token of the Telegram bot you created with BotFather.
2. Choose a data directory. Press Enter to use `./data`.
3. To enable Cloud, enter the ID of a private Telegram channel where the bot is an administrator. Press Enter to skip Cloud.

The program creates `server_config.json` in the current directory and starts polling. Start it again from the same directory to reuse your configuration. Press Ctrl+C to stop the server. Keep the bot token and the data directory private.

To move an existing deployment, copy its `server_config.json` and data directory. If no Cloud channel is set in the configuration file, the server continues to use the one stored in the database.

Client releases are published on [GitHub](https://github.com/BYlbyshik/NOXIS/releases).
