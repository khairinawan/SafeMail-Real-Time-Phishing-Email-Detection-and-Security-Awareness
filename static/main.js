// SafeMail - Main JavaScript
document.addEventListener('DOMContentLoaded', function() {
    // Add any client-side enhancements here
    const textareas = document.querySelectorAll('textarea');
    textareas.forEach(ta => {
        ta.addEventListener('paste', function() {
            // Optional: Show feedback when content is pasted
            this.classList.add('has-content');
        });
    });
});
