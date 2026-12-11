#!/bin/bash
# -no-pie + -fcf-protection=none => addresses fixed, PLT simple
for f in tests/*.c; do
  out="${f%.c}"
  gcc -O0 -g -no-pie -fno-pie -fcf-protection=none -fno-stack-protector -o "$out" "$f" && echo "built $out"
done
