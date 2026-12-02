import { defineI18nUI } from "fumadocs-ui/i18n"

import { i18n } from "@/lib/i18n"

export const i18nUI = defineI18nUI(i18n, {
  en: { displayName: "English" },
  ko: {
    displayName: "한국어",
    "Search(search trigger)": "검색",
    "Search(search dialog)": "문서 검색",
    "No results found(search dialog)": "검색 결과가 없습니다",
    "Search failed(search dialog)": "검색에 실패했습니다",
    "On this page(table of contents)": "이 페이지의 내용",
    "No Headings(table of contents)": "제목 없음",
    "Table of Contents(inline table of contents)": "목차",
    "Next Page(pagination)": "다음",
    "Previous Page(pagination)": "이전",
    "Last updated on(page footer)": "마지막 수정",
    "Choose a language(language switcher)": "언어 선택",
    "Skip to Content(skip link)": "본문으로 건너뛰기",
    "Show Sidebar(sidebar)": "사이드바 열기",
    "Hide Sidebar(sidebar)": "사이드바 닫기",
    "Page Not Found(404 not found page)": "페이지를 찾을 수 없습니다",
    "Back to Home(404 not found page)": "홈으로",
  },
})
