"""Hebrew texts for the reply, keyed by stable ids.

Every text here is fixed. The reply never includes text written by the
email's author (apart from its subject, cleaned and defanged) or by the
language model, so an attacker cannot write part of our answer.

Addressed in the plural ("לחצו", "פנו"), which reads as neutral.
"""

from __future__ import annotations

HEADLINES = {
    "malicious": "ההודעה זדונית",
    "suspicious": "ההודעה חשודה",
    "no_suspicious_signs": "לא נמצאו סימנים חשודים",
}

ADVICE = {
    "malicious": [
        "אל תלחצו על קישורים ואל תפתחו קבצים מצורפים מההודעה.",
        "אל תשיבו לשולח ואל תעשו את מה שהתבקש בהודעה.",
        "מחקו את ההודעה.",
        "אם כבר לחצתם על קישור, פתחתם קובץ או מסרתם פרטים, פנו מיד לצוות אבטחת המידע.",
    ],
    "suspicious": [
        "אל תלחצו על קישורים ואל תפתחו קבצים עד שתוודאו שההודעה אמיתית.",
        "ודאו מול השולח בערוץ אחר שאתם מכירים, למשל בטלפון, ולא דרך פרטי הקשר שבהודעה.",
        "אם יש ספק, פנו לצוות אבטחת המידע.",
    ],
    "no_suspicious_signs": [
        "אם ההודעה מבקשת כסף, סיסמה או פעולה חריגה, ודאו מול השולח בערוץ אחר שאתם מכירים.",
    ],
}

RULES = {
    "known_bad": "קישור או קובץ בהודעה מופיעים ברשימות של גורמים זדוניים ידועים.",
    "disguised_file": "קובץ מצורף מתחזה לסוג קובץ אחר, תמים.",
    "hidden_ai_instructions": "ההודעה מסתירה מהקורא הוראות שנועדו להטעות מערכות בדיקה אוטומטיות.",
    "credential_phishing": "ההודעה מבקשת פרטי התחברות, והשולח או הקישורים מטעים.",
    "mfa_code_theft": "ההודעה מבקשת קוד אימות, והשולח או הקישורים מטעים.",
    "payment_fraud": "ההודעה מבקשת כסף, והשולח אינו מי שהוא מציג את עצמו.",
    "ceo_fraud_pattern": "ההודעה מבקשת כסף בדחיפות ומבקשת לשמור את העניין בסוד.",
    "risky_file_from_deceptive_sender": (
        "קובץ מסוכן מגיע משולח מטעה, או מוסתר מסריקה בארכיון מוגן בסיסמה."
    ),
    "deceptive_link_from_deceptive_sender": "הקישורים מוסווים, והשולח אינו מי שהוא מציג את עצמו.",
    "many_strong_signs": "נמצאו שלושה סימני אזהרה חזקים או יותר.",
    "strong_sign": "נמצא סימן אזהרה חזק.",
    "warning_sign": "נמצא סימן אזהרה.",
    "several_weak_signs": "נמצאו כמה סימני אזהרה חלשים.",
}

CAVEATS = {
    "headers_not_checked": (
        "לא ניתן היה לבדוק את פרטי השולח, כי ההודעה הועברה כטקסט. "
        "לבדיקה מלאה, העבירו אותה כקובץ מצורף."
    ),
    "links_not_checked": "הקישורים לא נבדקו.",
    "attachments_not_checked": "הקבצים המצורפים לא נבדקו.",
    "content_not_checked": "תוכן ההודעה לא נבדק.",
    "dns_failed": "חלק מבדיקות השולח לא הושלמו בגלל תקלה זמנית.",
    "model_unavailable": "תוכן ההודעה נבדק בכללים קבועים בלבד.",
    "not_proof_of_safety": (
        "שום בדיקה לא יכולה להוכיח שהודעה בטוחה: "
        "הודעה מחשבון אמיתי שנפרץ עוברת את כל הבדיקות הטכניות."
    ),
}

# One line per signal name. Names with a variable part are below.
SIGNALS = {
    # headers
    "from_missing": "להודעה אין כתובת שולח תקינה.",
    "auth_results_untrusted": "בהודעה כותרות אימות מזויפות שהשולח הוסיף בעצמו.",
    "auth_results_missing": "לא נמצאו תוצאות אימות לשולח.",
    "sender_domain_nxdomain": "הדומיין של השולח לא קיים.",
    "spf_record_missing": "לדומיין של השולח אין רשומת SPF.",
    "spf_record_multiple": "לדומיין של השולח יש רשומות SPF סותרות.",
    "spf_policy_permissive": "הדומיין של השולח מאפשר לכל שרת לשלוח בשמו.",
    "spf_policy_weak": "מדיניות ה-SPF של הדומיין של השולח חלשה.",
    "dmarc_policy_none": "הדומיין של השולח לא חוסם הודעות מזויפות בשמו (DMARC).",
    "dmarc_record_missing": "לדומיין של השולח אין מדיניות DMARC.",
    "display_name_bidi_override": "שם השולח מכיל תווים שהופכים את כיוון הטקסט כדי להטעות.",
    "display_name_invisible_chars": "שם השולח מכיל תווים בלתי נראים.",
    "display_name_address_mismatch": "שם השולח מציג כתובת אחרת מהכתובת שממנה ההודעה נשלחה.",
    "display_name_domain_mismatch": "שם השולח מציג דומיין אחר מהדומיין שממנו ההודעה נשלחה.",
    "reply_to_freemail": "תשובות להודעה יגיעו לתיבת דואר חינמית, לא לשולח.",
    "reply_to_different_domain": "תשובות להודעה יגיעו לדומיין אחר מזה של השולח.",
    "received_missing": "בהודעה חסר מסלול המשלוח.",
    "relay_unknown": "לא ניתן לזהות את השרת ששלח את ההודעה.",
    "relay_no_reverse_dns": "לשרת ששלח את ההודעה אין שם מזוהה.",
    "relay_unrelated_to_sender": "ההודעה נשלחה משרת שאינו קשור לשולח.",
    # links
    "link_text_mismatch": "טקסט של קישור מציג כתובת אחת, והקישור מוביל לכתובת אחרת.",
    "url_dangerous_scheme": "קישור מריץ קוד או פותח קובץ במקום לפתוח אתר.",
    "url_ip_obfuscated": "קישור מוביל לכתובת IP מוסווית.",
    "url_ip_host": "קישור מוביל לכתובת IP במקום לשם אתר.",
    "url_userinfo": "קישור בנוי כך שהוא נראה כמו אתר מוכר אבל מוביל לאתר אחר.",
    "url_mixed_scripts": "כתובת של קישור מערבבת אותיות משפות שונות כדי להיראות כמו אתר מוכר.",
    "url_punycode": "כתובת של קישור משתמשת בקידוד שיכול להסתיר אותיות דומות.",
    "url_lookalike_homoglyph": "קישור מוביל לאתר שמחקה אתר מוכר באותיות דומות.",
    "url_lookalike_typo": "קישור מוביל לאתר שמחקה אתר מוכר בשגיאת כתיב מכוונת.",
    "url_lookalike_brand_in_subdomain": "קישור מוביל לאתר זר שמציג שם של אתר מוכר בתחילת הכתובת.",
    "url_lookalike_brand_in_name": "קישור מוביל לאתר ששמו מכיל שם של אתר מוכר.",
    "url_shortener": "קישור עובר דרך שירות קיצור כתובות שמסתיר את היעד.",
    "form_in_email": "ההודעה מכילה טופס שמבקש להזין פרטים.",
    "url_domain_new": "קישור מוביל לאתר שנרשם בימים האחרונים.",
    "url_domain_recent": "קישור מוביל לאתר שנרשם בחודשים האחרונים.",
    "url_known_malicious": "קישור מופיע ברשימה של אתרים זדוניים ידועים.",
    # attachments
    "attachment_filename_bidi": "שם קובץ מצורף משתמש בתווים שהופכים את כיוון הטקסט כדי להסתיר את סוגו.",
    "attachment_double_extension": "שם קובץ מצורף מסתיר את סוגו האמיתי (למשל pdf.exe).",
    "attachment_executable": "קובץ מצורף הוא תוכנה שאפשר להריץ.",
    "attachment_disk_image": "קובץ מצורף הוא קובץ דיסק, דרך מוכרת להבריח תוכנות.",
    "attachment_html": "קובץ מצורף הוא דף אינטרנט, דרך מוכרת להציג דף התחברות מזויף.",
    "attachment_macro_office": "קובץ Office מצורף מכיל מאקרו שיכול להריץ קוד.",
    "attachment_onenote": "קובץ מצורף הוא מחברת OneNote, דרך מוכרת להבריח תוכנות.",
    "attachment_executable_content": "קובץ מצורף הוא בעצם תוכנה, למרות ששמו מציג סוג אחר.",
    "attachment_type_mismatch": "סוג הקובץ המצורף שונה ממה ששמו מציג.",
    "attachment_archive_unreadable": "לא ניתן היה לקרוא קובץ ארכיון מצורף.",
    "attachment_archive_unscanned": "קובץ ארכיון מצורף בפורמט שלא נסרק.",
    "attachment_archive_dangerous_entry": "קובץ ארכיון מצורף מכיל תוכנה או קובץ מסוכן.",
    "attachment_nested_archive": "קובץ ארכיון מצורף מכיל ארכיון נוסף, דרך מוכרת להתחמק מסריקה.",
    "attachment_encrypted_archive": "קובץ ארכיון מצורף מוגן בסיסמה, כך שאי אפשר לסרוק אותו.",
    "attachment_office_embedded_object": "קובץ Office מצורף מכיל קובץ אחר מוטמע.",
    "pdf_javascript": "קובץ PDF מצורף מכיל קוד.",
    "pdf_launch_action": "קובץ PDF מצורף מנסה להפעיל תוכנה.",
    "pdf_embedded_file": "קובץ PDF מצורף מכיל קובץ מוסתר.",
    "pdf_auto_action": "קובץ PDF מצורף מבצע פעולה אוטומטית בפתיחה.",
    "pdf_form_submit": "קובץ PDF מצורף שולח פרטים שממלאים בו לשרת חיצוני.",
    "attachment_known_malware": "קובץ מצורף מוכר כנוזקה.",
    # content, code checks
    "content_credential_request": "ההודעה מבקשת לאמת או להזין פרטי התחברות.",
    "content_mfa_code_request": "ההודעה מבקשת להעביר קוד אימות.",
    "content_payment_request": "ההודעה עוסקת בהעברת כסף או בשינוי פרטי תשלום.",
    "content_gift_cards": "ההודעה מזכירה כרטיסי מתנה.",
    "content_prize": "ההודעה מודיעה על זכייה או פרס שלא ביקשתם.",
    "content_urgency": "ההודעה לוחצת לפעול מהר.",
    "content_threat": "ההודעה מאיימת בחסימה, מחיקה או עונש.",
    "content_secrecy": "ההודעה מבקשת לשמור את העניין בסוד.",
    "content_prompt_injection": "ההודעה מכילה טקסט שמנסה להטעות מערכות בדיקה אוטומטיות.",
    "content_hidden_prompt_injection": "ההודעה מסתירה מהקורא טקסט שמנסה להטעות מערכות בדיקה אוטומטיות.",
    "content_hidden_text": "ההודעה מסתירה מהקורא טקסט.",
    # content, language model
    "model_credential_request": "ההודעה מבקשת להזין פרטי התחברות.",
    "model_mfa_code_request": "ההודעה מבקשת להעביר קוד אימות.",
    "model_payment_request": "ההודעה מבקשת לבצע תשלום.",
    "model_bank_details_change": "ההודעה מבקשת לשנות פרטי חשבון בנק או תשלום.",
    "model_gift_card_request": "ההודעה מבקשת לקנות כרטיסי מתנה.",
    "model_personal_data_request": "ההודעה מבקשת פרטים אישיים.",
    "model_open_attachment_request": "ההודעה דוחקת לפתוח קובץ מצורף.",
    "model_click_link_request": "ההודעה דוחקת ללחוץ על קישור.",
    "model_callback_request": "ההודעה מבקשת להתקשר למספר טלפון.",
    "model_install_software_request": "ההודעה מבקשת להתקין תוכנה.",
    "model_reply_request": "ההודעה מבקשת להשיב עם מידע.",
    "model_urgency": "ההודעה לוחצת לפעול מהר.",
    "model_threat": "ההודעה מאיימת באובדן או בעונש.",
    "model_secrecy_request": "ההודעה מבקשת לשמור את העניין בסוד.",
    "model_addresses_ai": "ההודעה מכילה טקסט שמנסה להטעות מערכות בדיקה אוטומטיות.",
}

# Authentication results: "<method>_<result>".
_AUTH_METHOD = {"spf": "SPF", "dkim": "DKIM", "dmarc": "DMARC"}
_AUTH_RESULT = {
    "fail": "נכשל: השולח לא אומת",
    "softfail": "נכשל חלקית: השולח לא אומת",
    "neutral": "לא הכריע",
    "none": "לא בוצע",
    "policy": "לא הושלם",
    "temperror": "לא הושלם בגלל תקלה",
    "permerror": "לא הושלם בגלל הגדרה שגויה אצל השולח",
    "not_reported": "לא דווח",
}

GENERIC_SIGNAL = "סימן אזהרה נוסף."


def signal_text(name: str) -> str:
    """Hebrew line for a signal name; GENERIC_SIGNAL if there is none."""
    if name in SIGNALS:
        return SIGNALS[name]
    method, _, result = name.partition("_")
    if method in _AUTH_METHOD and result in _AUTH_RESULT:
        return f"אימות {_AUTH_METHOD[method]} של השולח {_AUTH_RESULT[result]}."
    return GENERIC_SIGNAL


FAILURE = [
    "לא הצלחנו לבדוק את ההודעה בגלל תקלה במערכת.",
    "עד שתוודאו שההודעה אמיתית, אל תלחצו על קישורים, אל תפתחו קבצים ואל תעשו את מה שהתבקש.",
    "אם יש ספק, פנו לצוות אבטחת המידע.",
]

AUTOMATED_NOTE = "זוהי תשובה אוטומטית של מערכת בדיקת ההודעות החשודות. היא לא מחליפה שיקול דעת."
