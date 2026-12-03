/*
 * SPDX-FileCopyrightText: Copyright © 2017 WebGoat authors
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
package org.owasp.webgoat.lessons.authbypass;

import java.util.HashMap;
import java.util.Map;

/** Created by appsec on 7/18/17. */
public class AccountVerificationHelper {

  // simulating database storage of verification credentials
  private static final Integer VERIFY_USER_ID = 1223445;
  private static final String SEC_QUESTION_0 = "secQuestion0";
  private static final String SEC_QUESTION_1 = "secQuestion1";
  private static final Map<String, String> userSecQuestions = new HashMap<>();

  static {
    userSecQuestions.put(SEC_QUESTION_0, "Dr. Watson");
    userSecQuestions.put(SEC_QUESTION_1, "Baker Street");
  }

  private static final Map<Integer, Map<String, String>> secQuestionStore = new HashMap<>();

  static {
    secQuestionStore.put(VERIFY_USER_ID, userSecQuestions);
  }

  // end 'data store set up'

  // this is to aid feedback in the attack process and is not intended to be part of the
  // 'vulnerable' code
  public boolean didUserLikelylCheat(HashMap<String, String> submittedAnswers) {
    boolean likely = false;

    if (submittedAnswers.size() == secQuestionStore.get(VERIFY_USER_ID).size()) {
      likely = true;
    }

    if ((submittedAnswers.containsKey(SEC_QUESTION_0)
            && submittedAnswers
                .get(SEC_QUESTION_0)
                .equals(secQuestionStore.get(VERIFY_USER_ID).get(SEC_QUESTION_0)))
        && (submittedAnswers.containsKey(SEC_QUESTION_1)
            && submittedAnswers
                .get(SEC_QUESTION_1)
                .equals(secQuestionStore.get(VERIFY_USER_ID).get(SEC_QUESTION_1)))) {
      likely = true;
    } else {
      likely = false;
    }

    return likely;
  }

  // end of cheating check ... the method below is the one of real interest. Can you find the flaw?

  public boolean verifyAccount(Integer userId, HashMap<String, String> submittedQuestions) {
    // short circuit if no questions are submitted
    if (submittedQuestions.entrySet().size() != secQuestionStore.get(VERIFY_USER_ID).size()) {
      return false;
    }

    if (submittedQuestions.containsKey(SEC_QUESTION_0)
        && !submittedQuestions
            .get(SEC_QUESTION_0)
            .equals(secQuestionStore.get(VERIFY_USER_ID).get(SEC_QUESTION_0))) {
      return false;
    }

    if (submittedQuestions.containsKey(SEC_QUESTION_1)
        && !submittedQuestions
            .get(SEC_QUESTION_1)
            .equals(secQuestionStore.get(VERIFY_USER_ID).get(SEC_QUESTION_1))) {
      return false;
    }

    // else
    return true;
  }
}
