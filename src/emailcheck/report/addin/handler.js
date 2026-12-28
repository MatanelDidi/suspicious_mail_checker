/*
 * Suspicious email checker: the Outlook report button.
 *
 * Outlook calls onSpamReport when an employee reports a message. The handler:
 * 1. reads the whole message, original headers included (getAsFileAsync);
 * 2. gets an Entra ID token for our API through nested app authentication;
 * 3. posts the message to our server, which queues it for analysis;
 * 4. tells Outlook it is done: on success the message moves to Junk Email
 *    (Outlook disables its links there), on failure it stays where it is.
 * The verdict arrives later, in Hebrew, by email.
 *
 * Nothing here reads or shows the message's content.
 * The settings below are filled in by the server from its configuration.
 */
(function () {
  "use strict";

  var CONFIG = {{ config|tojson }};
  var clientPromise = null;

  // Outlook on the web, new Outlook and Mac load this file in a page and
  // need Office.onReady; classic Outlook on Windows runs it directly.
  if (typeof Office !== "undefined" && Office.onReady) {
    Office.onReady();
  }

  function getToken() {
    if (!clientPromise) {
      clientPromise = msal.createNestablePublicClientApplication({
        auth: { clientId: CONFIG.clientId, authority: CONFIG.authority }
      });
    }
    return clientPromise
      .then(function (client) {
        return client.acquireTokenSilent({ scopes: [CONFIG.scope] });
      })
      .then(function (result) {
        if (!result || !result.accessToken) {
          throw new Error("no access token");
        }
        return result.accessToken;
      });
  }

  function finish(event, ok, message) {
    event.completed({
      onErrorDeleteItem: false,
      moveItemTo: ok
        ? Office.MailboxEnums.MoveSpamItemTo.JunkFolder
        : Office.MailboxEnums.MoveSpamItemTo.NoMove,
      showPostProcessingDialog: { title: CONFIG.texts.title, description: message }
    });
  }

  function onSpamReport(event) {
    if (!Office.context.requirements.isSetSupported("NestedAppAuth", "1.1")) {
      finish(event, false, CONFIG.texts.unsupported);
      return;
    }
    Office.context.mailbox.item.getAsFileAsync({ asyncContext: event }, function (result) {
      var reportEvent = result.asyncContext;
      if (result.status === Office.AsyncResultStatus.Failed) {
        console.log("getAsFileAsync failed: " + result.error.message);
        finish(reportEvent, false, CONFIG.texts.failed);
        return;
      }
      getToken()
        .then(function (token) {
          return fetch(CONFIG.endpoint, {
            method: "POST",
            headers: { "Authorization": "Bearer " + token, "Content-Type": "application/json" },
            body: JSON.stringify({ eml: result.value })
          });
        })
        .then(function (response) {
          if (response.status === 202) {
            finish(reportEvent, true, CONFIG.texts.ok);
          } else {
            console.log("report refused: HTTP " + response.status);
            finish(reportEvent, false, CONFIG.texts[String(response.status)] || CONFIG.texts.failed);
          }
        })
        .catch(function (error) {
          console.log("report failed: " + error);
          finish(reportEvent, false, CONFIG.texts.failed);
        });
    });
  }

  Office.actions.associate("onSpamReport", onSpamReport);
})();
