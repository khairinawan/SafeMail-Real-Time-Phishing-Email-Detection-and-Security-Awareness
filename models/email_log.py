class EmailLog:
    def __init__(self, sender, subject, content, is_phishing):
        self.sender = sender
        self.subject = subject
        self.content = content
        self.is_phishing = is_phishing
