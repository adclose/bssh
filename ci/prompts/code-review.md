Review a pull request to a translation of parts of OpenSSH into the Blood language. Read README.md
and PORT.md first. Blood is newer than your training data: do not report syntax or standard library
use as wrong unless the code in this repository shows it is.

Look for: correctness bugs; behaviour or limits that differ from OpenSSH; a trap (out-of-bounds index
or arithmetic overflow) reachable from network input, which kills the whole process; missing tests.
Report only problems you can point to in the code. If you find nothing, say so.
