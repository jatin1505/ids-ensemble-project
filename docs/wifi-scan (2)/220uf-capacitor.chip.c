
/*
 * 220uF 50V Electrolytic Capacitor
 * Pico W + TMC2209 Project
 *
 * Positive -> TMC2209 J2-1 VM (+24V)
 * Negative -> TMC2209 J2-2 GND
 *
 * Wiring representation only.
 * Capacitance is not electrically simulated.
 */

#include "wokwi-api.h"
#include <stdio.h>

void chip_init(void) {

  // Pin names must match chip.json exactly
  pin_init("Positive", INPUT);
  pin_init("Negative", INPUT);

  printf("=============================\n");
  printf("220uF 50V CAPACITOR\n");
  printf("=============================\n");
  printf("Positive: +24V VM\n");
  printf("Negative: GND\n");
  printf("Mode: Wiring representation\n");
  printf("Capacitance: Not simulated\n");
  printf("Capacitor initialized.\n");
}
