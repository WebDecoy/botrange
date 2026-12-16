# Start python3 examples/check/site.py and run make build before recording.
# Run vhs examples/check/check.tape from the repository root.
Output docs/assets/check.gif
Output bin/check.mp4
Set Shell "bash"
Set Width 1320
Set Height 864
Set Padding 28
Set FontSize 21
Set FontFamily "Menlo"
Set Theme "GitHub Dark"
Set Framerate 15
Set TypingSpeed 32ms
Hide
Type "export PATH=$PWD/bin:$PATH; export PS1='\[\e[36m\]$ \[\e[0m\]'; clear"
Enter
Sleep 600ms
Show
Type "botrange check http://127.0.0.1:8731 --requests 1 --pause 200ms"
Enter
Sleep 12s
