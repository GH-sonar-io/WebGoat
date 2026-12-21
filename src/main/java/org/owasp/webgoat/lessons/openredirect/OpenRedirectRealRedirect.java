/*
 * SPDX-FileCopyrightText: Copyright © 2025 WebGoat authors
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
package org.owasp.webgoat.lessons.openredirect;

import java.util.Set;
import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.servlet.ModelAndView;

/**
 * Provides a real 302 redirect for experimentation separate from assignment scoring.
 */
@Controller
public class OpenRedirectRealRedirect {

  // Only allow redirecting to a small set of known, trusted destinations.
  private static final Set<String> ALLOWED_URLS =
      Set.of("https://owasp.org/", "https://github.com/WebGoat/WebGoat");

  @GetMapping("/OpenRedirect/realRedirect")
  public ModelAndView real(@RequestParam("url") String url) {
    if (ALLOWED_URLS.contains(url)) {
      return new ModelAndView("redirect:" + url);
    }
    return new ModelAndView("redirect:/WebGoat/login");
  }
}
