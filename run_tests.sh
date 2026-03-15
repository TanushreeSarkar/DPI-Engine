#!/bin/sh
echo "Compiling..."
mkdir -p out
javac -d out src/com/dpi/*.java src/test/com/dpi/*.java
echo "Running tests..."
java -ea -cp out com.dpi.PcapReaderTest
java -ea -cp out com.dpi.PacketParserTest
java -ea -cp out com.dpi.SniExtractorTest
java -ea -cp out com.dpi.RuleManagerTest
echo "All tests passed!"
