# A setup, then from a folder to an agent at work in a sandbox, and its change back in the
# folder and run: the setup again.
# The folder is a clone of this checkout whose splash of `umpio setup` draws nothing
# (setup.sh), and Claude, answering from canned.py, writes cli/src/splash.rs as this
# checkout has it.
# `just casts` records it. The waits of builds are skipped, never what they print.

Output docs/casts/hello.gif

Set Shell "fish"
Set Theme "Catppuccin Mocha"
Set FontSize 16
Set Width 1200
Set Height 880
Set Padding 20
Set TypingSpeed 30ms

Hide
Type "source docs/casts/setup.fish" Enter
Wait+Screen@600s /demo ❯/
# The env builds umpio's tests once it is up, so Claude's run of them builds only its change.
Type "set -x UMPIO_CAST_WARM 'mkdir -p frontend/dist && cargo test -q -p cli --no-run'" Enter
Type "set -x UMPIO_CAST_CLEAR 1" Enter
Type "cd umpio && clear" Enter
Sleep 500ms
Show
Sleep 1s

# The clone as it is: its setup before the change (bin/umpio runs the clone's build).
Type "umpio setup"
Sleep 400ms
Enter
Wait+Screen@120s /Next: run/
Sleep 3s

Type "umpio init --name pickle --agent claude"
Sleep 500ms
Enter
Wait+Screen@60s /Create it\?/
Sleep 2500ms
Enter
# Its first seconds show; the rest of the wait and the installs are skipped. The next
# scene starts on a clear screen (UMPIO_CAST_CLEAR: keys typed meanwhile would go to `up`).
Sleep 2500ms
Hide
Wait+Screen@900s /^~\/demo\/umpio ❯\s*$/
Show

# Inside the env, where Claude runs without its permission prompts.
Type "umpio shell"
Sleep 400ms
Enter
Wait+Screen@60s /workspace \S+ %/
Sleep 600ms
Type "whoami"
Sleep 300ms
Enter
Sleep 1200ms
Type "claude --dangerously-skip-permissions"
Sleep 400ms
Enter
Wait+Screen@120s /bypass permissions on/
Sleep 800ms
Type@6ms "add a splash to `umpio setup`: the logo's jar as half-block pixel art, a firefly flying in through the open neck before the lid goes on, lighting the glass and its glint as it flashes, then landing where the logo's dot is and staying lit. Animate it once (~1.7 s) while setup detects the host, then leave the still frame. Plain under NO_COLOR, ASCII without UTF-8, nothing when piped, 80 columns."
Sleep 1s
Enter
# The wait of its test run is skipped.
Wait+Screen@120s /Its tests\./
Sleep 1500ms
Hide
# Claude's summary line ("Worked for 1s · done") picks a verb at random.
Wait+Screen@600s /for [0-9ms ]+s · done/
Show
Sleep 2500ms
Type "/exit"
Sleep 500ms
Enter
Wait+Screen@60s /Resume this session/
Sleep 800ms
Type "exit"
Sleep 300ms
Enter
Sleep 1500ms

Type "umpio pull"
Sleep 500ms
Enter
Wait+Screen@60s /\[y\/N\]/
Sleep 1500ms
Type "y"
Sleep 300ms
Enter
Wait+Screen@60s /wrote 1 file/
Sleep 1500ms

# The pulled code is built, so the setup about to run starts at once.
Hide
Type "cargo build -q -p cli; and clear" Enter
Wait+Screen@600s /^~\/demo\/umpio ❯\s*$/
Show

Type "umpio setup"
Sleep 500ms
Enter
Wait+Screen@120s /Next: run/
Sleep 4500ms
