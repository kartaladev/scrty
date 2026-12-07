package passwordreset

import (
	"context"
	"log/slog"
	"strings"
	"time"

	"github.com/kartaladev/scrty/admin"
	"github.com/kartaladev/scrty/identity"
	"github.com/kartaladev/scrty/internal/detach"
	"github.com/kartaladev/scrty/notify"
)

// noticeTimeout bounds the changed-password notice, sent detached from the
// caller's cancellation. It matches the built-in SMTP sender's own bound on a
// send; a queued sender returns long before it.
const noticeTimeout = 30 * time.Second

// LinkRenderer turns a link and the instant it expires into a message. It
// renders the reset message (WithResetRenderer) and the invitation message
// (WithInvitationRenderer).
//
// Whatever it returns, the recipient is forced to the user's verified email:
// a renderer is for wording, not for choosing who receives a live credential.
type LinkRenderer func(link string, expiresAt time.Time) notify.Message

// NoticeRenderer turns the instant a password changed into the notice sent to
// the user (WithChangedNoticeRenderer). The recipient is forced to the user's
// verified email.
type NoticeRenderer func(changedAt time.Time) notify.Message

// defaultEmailChangeNoticeRenderer writes the email-change notice. It carries
// no link, and neither the new address nor any other: it is sent to the address
// the account no longer has, which may be one the owner no longer controls or
// one an attacker is watching, so it says only that the change happened.
func defaultEmailChangeNoticeRenderer(changedAt time.Time) notify.Message {
	return notify.Message{
		Subject: "The email address of your account was changed",
		TextBody: "The email address of your account was changed at " + changedAt.UTC().Format(timeLayout) + "." +
			"\n\nIf you made this change, you need do nothing." +
			"\n\nIf you did not, contact your administrator or support at once.\n",
	}
}

// timeLayout writes an instant for a person, in UTC.
const timeLayout = "2 January 2006 15:04 MST"

// defaultResetRenderer writes a neutral plain-text reset message, naming no
// product, and leaves From to the sender's default.
func defaultResetRenderer(link string, expiresAt time.Time) notify.Message {
	return notify.Message{
		Subject: "Reset your password",
		TextBody: "Someone asked to reset the password of your account. If it was you, " +
			"use this link to choose a new password:\n\n" + link +
			"\n\nIt can be used once, and it expires at " + expiresAt.UTC().Format(timeLayout) + "." +
			"\n\nIf it was not you, you can ignore this message: your password has not changed.\n",
	}
}

// defaultInvitationRenderer writes a neutral plain-text invitation, naming no
// product, and leaves From to the sender's default.
func defaultInvitationRenderer(link string, expiresAt time.Time) notify.Message {
	return notify.Message{
		Subject: "Set your password",
		TextBody: "An account was created for you. Use this link to choose your password:\n\n" + link +
			"\n\nIt can be used once, and it expires at " + expiresAt.UTC().Format(timeLayout) + ".\n",
	}
}

// defaultNoticeRenderer writes the changed-password notice. It carries no link
// and no password, so a copy that reaches the wrong mailbox opens nothing.
func defaultNoticeRenderer(changedAt time.Time) notify.Message {
	return notify.Message{
		Subject: "Your password was changed",
		TextBody: "The password of your account was changed at " + changedAt.UTC().Format(timeLayout) + "." +
			"\n\nIf you made this change, you need do nothing." +
			"\n\nIf you did not, someone else may control your email: secure your email account, " +
			"then reset your password again and contact your administrator.\n",
	}
}

// notifyChanged sends the changed-password notice to to, detached from the
// caller's cancellation and bounded by noticeTimeout, so a client that hung up
// once the password was set does not stop the user being told. A failure is
// logged and changes nothing.
func (r *Resets) notifyChanged(ctx context.Context, to string, changedAt time.Time) {
	if to == "" {
		r.logger.LogAttrs(ctx, slog.LevelError, "passwordreset: the password was set and the user has no email to notify")

		return
	}

	nctx, cancel := detach.Bounded(ctx, noticeTimeout)
	defer cancel()

	r.send(nctx, r.noticeRenderer(changedAt), to, "passwordreset: the password-changed notice could not be sent")
}

// EmailChangeNotifier returns the notifier to give admin.WithEmailChangeNotice,
// so the previous address of an account hears that its email was changed. It
// renders the notice (WithEmailChangeNoticeRenderer) and sends it through the
// sender this Resets was built over, with no new wiring.
//
// The default notice says only that the account's email was changed at the
// given time, and to contact support when it was not the owner's doing. It
// carries no link and no address: the previous address may be one an attacker
// reads. Whatever the renderer returns, the recipient is forced to previous,
// so a renderer is for wording, not for choosing who is told.
//
// It returns the sender's failure as the sender gave it, for errors.Is and
// errors.As; the failure may quote the address, so the caller logs its type
// and never its text, as admin.Users does. A nil or blank previous address
// sends nothing and returns nil: there is nobody to tell, the administration
// service never asks for it, and a notice built for no one cannot be refused
// by a sender. The omission is logged at ERROR, naming the user.
//
// The call uses ctx as given. admin.Users detaches it from the caller's
// cancellation and bounds it, so a notifier used elsewhere should be bounded
// by its caller.
func (r *Resets) EmailChangeNotifier() admin.EmailChangeNotifier {
	return func(ctx context.Context, user identity.UserID, previous string, changedAt time.Time) error {
		if strings.TrimSpace(previous) == "" {
			r.logger.LogAttrs(ctx, slog.LevelError,
				"passwordreset: an email change was reported with no previous address to notify",
				slog.String("user", string(user)))

			return nil
		}

		return r.deliver(ctx, r.emailNoticeRenderer(changedAt), previous)
	}
}
