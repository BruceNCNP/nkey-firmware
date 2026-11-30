/*
 * This file is part of the Pico FIDO distribution (https://github.com/polhenarejos/pico-fido).
 * Copyright (c) 2022 Pol Henarejos.
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU Affero General Public License as published by
 * the Free Software Foundation, version 3.
 */

#ifndef MAINTENANCE_H
#define MAINTENANCE_H

#include <stdbool.h>
#include <stdint.h>

/* RAM-only maintenance / batch-auth skip window. Power loss clears it.
 * Idle 3s sliding renewal (reset on each skip / refresh). No fixed total
 * duration hard cap; close with maintenance_close() / MAINT_CLOSE. */

bool maintenance_active(void);
void maintenance_open(void);
void maintenance_close(void);
/* Extend idle deadline while open. Returns false if the window is not active. */
bool maintenance_refresh(void);
uint16_t maintenance_remaining_s(void);
bool maintenance_skip_button(void);

#endif
