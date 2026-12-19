-- Apple Mail rule action: copy the one-time code from incoming mail to the clipboard.
-- Install: save as ~/Library/Application Scripts/com.apple.mail/otpsieve.applescript, then add a
-- Mail rule (Mail > Settings > Rules) with the action "Run AppleScript" > otpsieve.
-- Needs `otpsieve` on disk; adjust otpsievePath if `which otpsieve` says otherwise.
-- Example only: it is not run in CI.

property otpsievePath : "~/.local/bin/otpsieve"

using terms from application "Mail"
	on perform mail action with messages theMessages for rule theRule
		repeat with eachMessage in theMessages
			set rawSource to source of eachMessage
			set tmpPath to (do shell script "mktemp -t otpsieve")
			try
				set fileRef to open for access (POSIX file tmpPath) with write permission
				write rawSource to fileRef as «class utf8»
				close access fileRef
				set theCode to do shell script otpsievePath & " --raw " & quoted form of tmpPath & " || true"
			on error
				set theCode to ""
			end try
			do shell script "rm -f " & quoted form of tmpPath
			if theCode is not "" then
				set the clipboard to theCode
				display notification "Code copied to the clipboard" with title "otpsieve"
			end if
		end repeat
	end perform mail action with messages
end using terms from
