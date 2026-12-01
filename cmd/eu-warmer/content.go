// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"fmt"
	"strings"
	"time"
)

// senderName is the stable, innocuous persona the warming mail sends as. It
// reads as an ordinary personal correspondent, never as a system/bot. Combined
// with the [LH-####] subject code it is the operator's recognition signal:
// "mail from Wren Holloway with an [LH-####] tag in the subject is warm-up
// traffic" — without the word "warming" ever appearing on the wire.
const senderName = "Wren Holloway"

// subjectMarker is the consistent, observer-innocuous marker every warming
// subject carries. To any third party it looks like a newsletter / thread
// reference code (think "[LH-0042]" ≈ a digest issue number). To the operator
// it is the unambiguous "this is warm-up mail" flag. n is the monotonic send
// counter (state.TotalSent+1), zero-padded to 4 digits so the codes sort.
func subjectMarker(n int) string {
	return fmt.Sprintf("[LH-%04d]", n)
}

// message is one rendered warming email: a varied, human subject + body. The
// subject already includes the [LH-####] marker.
type message struct {
	Subject string
	Body    string
}

// bodyTemplate is a natural-looking note. {{N}} is replaced with the digest
// number so the body reads like a real recurring personal digest, reinforcing
// the "ordinary correspondence" look without being templated-obvious (each
// template has its own voice, opener, and sign-off).
type bodyTemplate struct {
	subjectStem string // human part of the subject, before the marker
	body        string
}

// templates is the rotating pool of 8 DISTINCT message bodies. They are short,
// personal, and varied — a weekend note, a reading list, a garden update, a
// running log, etc. None is salesy, list-like, or templated-looking; none
// carries links, unsubscribe headers, or marketing language (which would read
// as bulk and hurt the very reputation we are building). The {{N}} token lets a
// couple of them reference the running digest number naturally.
var templates = []bodyTemplate{
	{
		subjectStem: "weekend notes",
		body: "Hey,\n\n" +
			"Quiet weekend here. Finally cleared the back of the garage and found that " +
			"box of photos we thought was lost. Spent way too long going through them.\n\n" +
			"Made a big pot of chili that turned out better than usual — I think it was the " +
			"extra smoked paprika. Will write the amounts down before I forget again.\n\n" +
			"Talk soon,\nWren\n",
	},
	{
		subjectStem: "a couple of things I read",
		body: "Morning —\n\n" +
			"Two things worth your time this week. There was a long piece on how old " +
			"railway lines get turned into walking trails; surprisingly moving. And a " +
			"short essay on keeping a commonplace book that I keep thinking about.\n\n" +
			"No agenda, just thought you'd like them.\n\nWren\n",
	},
	{
		subjectStem: "garden update",
		body: "Hi,\n\n" +
			"The tomatoes finally took off. We went from nothing to more than we can eat " +
			"in about a week. If you want some, say the word and I'll set a bag aside.\n\n" +
			"The basil bolted in the heat but the mint is, as ever, trying to take over " +
			"the whole bed. Some things never change.\n\nWren\n",
	},
	{
		subjectStem: "running log, week #{{N}}",
		body: "Hey,\n\n" +
			"Slower week — legs felt heavy after the long one on Sunday, so I kept the " +
			"midweek runs easy. Still hit four days, which I'll take.\n\n" +
			"Signed up for the autumn 10k. No real time goal, just want to enjoy it and " +
			"not blow up at the halfway hill like last year.\n\n" +
			"More next week,\nWren\n",
	},
	{
		subjectStem: "that recipe you asked about",
		body: "Here it is, finally:\n\n" +
			"Roast the squash with a little oil and salt until the edges catch. Blitz with " +
			"stock, a roasted garlic clove or two, and a splash of cream. Finish with " +
			"toasted seeds on top.\n\n" +
			"That's basically it. Hard to get wrong, easy to make your own.\n\nWren\n",
	},
	{
		subjectStem: "from the workshop",
		body: "Hi there,\n\n" +
			"Spent the evening sharpening chisels, which sounds tedious and absolutely is, " +
			"but there's something satisfying about a tool that finally bites the way it " +
			"should.\n\n" +
			"Next project is a small bookshelf for the hallway. I'll send a photo when it's " +
			"less of a pile of offcuts.\n\nWren\n",
	},
	{
		subjectStem: "quiet news, issue #{{N}}",
		body: "Morning,\n\n" +
			"Not much to report, which is its own kind of good. The cat has claimed the " +
			"new chair as expected. The kettle finally died after years of loyal service, " +
			"so there's a small ceremony planned.\n\n" +
			"Hope your week is gently uneventful too.\n\nWren\n",
	},
	{
		subjectStem: "trip planning thoughts",
		body: "Hey,\n\n" +
			"Started loosely sketching the autumn trip. Leaning toward somewhere with hills " +
			"and slow trains rather than anything ambitious. A few good walks, a few good " +
			"meals, early nights.\n\n" +
			"No bookings yet, just daydreaming on paper. Will share the shortlist once it's " +
			"more than three scribbled town names.\n\nWren\n",
	},
}

// renderMessage builds the n-th warming message (n = monotonic send counter,
// 1-based). It selects a template by rotating through the pool (so consecutive
// sends never repeat a body until the pool is exhausted), substitutes the
// digest number, and appends the [LH-####] marker to the subject. `now` seeds
// nothing random — content is a deterministic function of n, which keeps it
// unit-testable and makes the operator's "what should I see" predictable.
func renderMessage(n int, now time.Time) message {
	if n < 1 {
		n = 1
	}
	tpl := templates[(n-1)%len(templates)]
	num := fmt.Sprintf("%d", n)
	stem := strings.ReplaceAll(tpl.subjectStem, "{{N}}", num)
	body := strings.ReplaceAll(tpl.body, "{{N}}", num)
	subject := stem + " " + subjectMarker(n)
	return message{Subject: subject, Body: body}
}

// templateCount is exported for tests asserting the pool has the required
// 5–8 distinct bodies.
func templateCount() int { return len(templates) }
