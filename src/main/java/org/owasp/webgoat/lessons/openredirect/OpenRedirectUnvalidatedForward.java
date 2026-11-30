/*
 * SPDX-FileCopyrightText: Copyright © 2025 WebGoat authors
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
package org.owasp.webgoat.lessons.openredirect;

import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

/**
 * Support endpoint for the Open Redirect lesson. INTENTIONALLY VULNERABLE: the redirect target is
 * taken from user input and is not validated against an allow-list.
 */
@RestController
public class OpenRedirectUnvalidatedForward {

  @GetMapping("/OpenRedirect/forward")
  public ResponseEntity<Void> forward(@RequestParam("target") String target) {
    return ResponseEntity.status(HttpStatus.FOUND).header(HttpHeaders.LOCATION, target).build();
  }
}
