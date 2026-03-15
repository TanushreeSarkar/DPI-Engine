#!/bin/sh
mkdir -p out
echo "Compiling..."
javac -d out src/com/dpi/*.java src/test/com/dpi/*.java
echo "Build complete. Classes compiled to 'out' directory."
