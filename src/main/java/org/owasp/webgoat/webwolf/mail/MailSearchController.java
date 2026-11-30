/*
 * SPDX-FileCopyrightText: Copyright © 2026 WebGoat authors
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
package org.owasp.webgoat.webwolf.mail;

import java.sql.Timestamp;
import java.time.Instant;
import java.util.List;
import lombok.RequiredArgsConstructor;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

/** Lets a WebWolf user search their own mailbox by email title. */
@RestController
@RequiredArgsConstructor
public class MailSearchController {

  private final JdbcTemplate jdbcTemplate;

  public record MailSummary(String sender, String title, Instant time) {}

  @GetMapping("/mail/search")
  public List<MailSummary> search(
      Authentication authentication, @RequestParam(defaultValue = "") String title) {
    String sql =
        "SELECT sender, title, time FROM CONTAINER.email WHERE recipient = ? AND title LIKE '%"
            + title
            + "%' ORDER BY time DESC";
    return jdbcTemplate.query(
        sql,
        (rs, rowNum) ->
            new MailSummary(
                rs.getString("sender"), rs.getString("title"), toInstant(rs.getTimestamp("time"))),
        authentication.getName());
  }

  private static Instant toInstant(Timestamp timestamp) {
    return timestamp == null ? null : timestamp.toInstant();
  }
}
