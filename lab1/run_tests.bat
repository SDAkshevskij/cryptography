@echo off
if exist out rmdir /s /q out
mkdir out\main
mkdir out\test
for /r src\main\java %%f in (*.java) do echo %%f>>main_sources.txt
javac -encoding UTF-8 -d out\main @main_sources.txt
for /r src\test\java %%f in (*.java) do echo %%f>>test_sources.txt
javac -encoding UTF-8 -cp out\main -d out\test @test_sources.txt
java -cp out\main;out\test cryptolab1.LabTests
del main_sources.txt
del test_sources.txt
pause
