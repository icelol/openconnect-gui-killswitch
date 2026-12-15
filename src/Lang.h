/*
 * Interface language: Russian or English, picked from the system language
 * unless the user chose one. Every user-visible string is written once in both
 * languages next to the code that shows it, so no translation tooling or
 * resource files are needed at build time.
 */
#pragma once

#include <QLocale>
#include <QSettings>
#include <QString>

namespace Lang {

// "system", "ru" or "en".
inline QString& choiceStorage()
{
    static QString choice = QStringLiteral("system");
    return choice;
}

inline void setChoice(const QString& choice)
{
    choiceStorage() = (choice == QLatin1String("ru") || choice == QLatin1String("en"))
        ? choice : QStringLiteral("system");
}

inline bool russian()
{
    const auto& choice = choiceStorage();
    if (choice == QLatin1String("ru")) return true;
    if (choice == QLatin1String("en")) return false;
    static const bool systemRussian = [] {
        const auto languages = QLocale::system().uiLanguages();
        return !languages.isEmpty() && languages.first().startsWith(QLatin1String("ru"), Qt::CaseInsensitive);
    }();
    return systemRussian;
}

inline QString t(const char* english, const char* russianText)
{
    return QString::fromUtf8(russian() ? russianText : english);
}

} // namespace Lang
