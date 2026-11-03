/* Seite „Zertifikat einrichten“: erkennt das Gerät am User-Agent, öffnet
   die passende Anleitung und stellt sie nach oben. Ohne Skript bleiben alle
   Anleitungen zum Aufklappen da; nichts wird nachgeladen. */
(function () {
	"use strict";
	var ua = navigator.userAgent || "";
	var os = null;
	// iPadOS meldet sich wie ein Mac, hat aber einen Touchscreen
	if (/iPhone|iPad|iPod/.test(ua) || (/Macintosh/.test(ua) && navigator.maxTouchPoints > 1)) {
		os = "ios";
	} else if (/Android/.test(ua)) {
		os = "android";
	} else if (/Windows/.test(ua)) {
		os = "windows";
	} else if (/Macintosh|Mac OS X/.test(ua)) {
		os = "macos";
	} else if (/Linux|X11/.test(ua) && !/CrOS/.test(ua)) {
		os = "linux";
	}
	var section = os && document.getElementById(os);
	if (!section) {
		return;
	}
	section.open = true;
	section.className += " detected";
	var badge = section.querySelector(".badge");
	if (badge) {
		badge.hidden = false;
	}
	var first = section.parentNode.querySelector("details.os");
	if (first && first !== section) {
		section.parentNode.insertBefore(section, first);
	}
	var note = document.getElementById("detected");
	if (note) {
		note.textContent = "Erkannt: " + section.getAttribute("data-name") +
			". Die passende Anleitung ist geöffnet; die anderen lassen sich aufklappen.";
		note.hidden = false;
	}
})();
