// The take-over's suggestions for the country and the time zone
// (launch-safety spec T9): where this browser says it is, offered beside a
// select that starts at "Not chosen yet". A suggestion is never a
// preselection; each is "" when there is nothing to offer.

// REGION_COUNTRIES is the country each region code names, as RouterOS's own
// list spells it (internal/intent/lists/routeros-7.24.1-wifi-countries.txt).
// The key is the code because every browser reports a region's code the same
// way, and its English name differently: Chromium calls MO "Macao", and FK
// "Falkland Islands (Islas Malvinas)". A region the list has no country for,
// such as Curaçao or Kosovo, has no key and gets no suggestion: a Wi-Fi
// country is a regulatory choice, never a guess. A code Intl.Locale replaces
// before the lookup (UK becomes GB) has no key either.
export const REGION_COUNTRIES: Record<string, string> = {
  AC: "Saint Helena, Ascension and Tristan da Cunha", AD: "Andorra", AE: "United Arab Emirates",
  AF: "Afghanistan", AG: "Antigua and Barbuda", AI: "Anguilla", AL: "Albania", AM: "Armenia",
  AR: "Argentina", AS: "American Samoa", AT: "Austria", AU: "Australia", AW: "Aruba",
  AX: "Aland Islands", AZ: "Azerbaijan", BA: "Bosnia and Herzegovina", BB: "Barbados",
  BD: "Bangladesh", BE: "Belgium", BF: "Burkina Faso", BG: "Bulgaria", BH: "Bahrain",
  BL: "Saint Barthelemy", BM: "Bermuda", BN: "Brunei Darussalam", BO: "Bolivia", BR: "Brazil",
  BS: "Bahamas", BT: "Bhutan", BY: "Belarus", BZ: "Belize", CA: "Canada",
  CF: "Central Africa Republic", CH: "Switzerland", CI: "Ivory Coast", CK: "Cook Islands",
  CL: "Chile", CM: "Cameroon", CN: "China", CO: "Colombia", CR: "Costa Rica",
  CX: "Christmas Island", CY: "Cyprus", CZ: "Czech", DE: "Germany", DK: "Denmark", DM: "Dominica",
  DO: "Dominican Republic", DZ: "Algeria", EC: "Ecuador", EE: "Estonia", EG: "Egypt", ES: "Spain",
  ET: "Ethiopia", FI: "Finland", FK: "Falkland Islands", FM: "Micronesia", FO: "Faroe Islands",
  FR: "France", GB: "United Kingdom", GD: "Grenada", GE: "Georgia", GF: "French Guiana",
  GG: "Guernsey", GH: "Ghana", GI: "Gibraltar", GL: "Greenland", GP: "Guadeloupe", GR: "Greece",
  GT: "Guatemala", GU: "Guam", GY: "Guyana", HK: "Hong Kong",
  HM: "Heard Island and McDonald Islands", HN: "Honduras", HR: "Croatia", HT: "Haiti",
  HU: "Hungary", ID: "Indonesia", IE: "Ireland", IL: "Israel", IM: "Isle of Man", IN: "India",
  IQ: "Iraq", IS: "Iceland", IT: "Italy", JE: "Jersey", JM: "Jamaica", JO: "Jordan", JP: "Japan",
  KE: "Kenya", KH: "Cambodia", KN: "Saint Kitts and Nevis", KR: "South Korea", KW: "Kuwait",
  KY: "Cayman Islands", KZ: "Kazakhstan", LB: "Lebanon", LC: "Saint Lucia", LI: "Liechtenstein",
  LK: "Sri Lanka", LS: "Lesotho", LT: "Lithuania", LU: "Luxembourg", LV: "Latvia", MA: "Morocco",
  MC: "Monaco", MD: "Moldova", ME: "Montenegro", MF: "Saint Martin", MH: "Marshall Islands",
  MK: "North Macedonia", MM: "Myanmar", MN: "Mongolia", MO: "Macau", MP: "Northern Mariana Islands",
  MQ: "Martinique", MR: "Mauritania", MS: "Montserrat", MT: "Malta", MU: "Mauritius",
  MV: "Maldives", MW: "Malawi", MX: "Mexico", MY: "Malaysia", NA: "Namibia", NC: "New Caledonia",
  NF: "Norfolk Island", NG: "Nigeria", NI: "Nicaragua", NL: "Netherlands", NO: "Norway",
  NP: "Nepal", NU: "Niue", NZ: "New Zealand", OM: "Oman", PA: "Panama", PE: "Peru",
  PF: "French Polynesia", PG: "Papua New Guinea", PH: "Philippines", PK: "Pakistan", PL: "Poland",
  PM: "Saint Pierre and Miquelon", PR: "Puerto Rico", PT: "Portugal", PW: "Palau", PY: "Paraguay",
  QA: "Qatar", RE: "Reunion", RO: "Romania", RS: "Serbia", RU: "Russia", RW: "Rwanda",
  SA: "Saudi Arabia", SE: "Sweden", SG: "Singapore",
  SH: "Saint Helena, Ascension and Tristan da Cunha", SI: "Slovenia", SJ: "Svalbard and Jan Mayen",
  SK: "Slovakia", SM: "San Marino", SN: "Senegal", SR: "Suriname", ST: "Sao Tome and Principe",
  SV: "El Salvador", SX: "Sint Maarten", TA: "Saint Helena, Ascension and Tristan da Cunha",
  TC: "Turks and Caicos", TD: "Chad", TF: "French Southern Territories", TG: "Togo", TH: "Thailand",
  TN: "Tunisia", TR: "Turkey", TT: "Trinidad and Tobago", TW: "Taiwan", TZ: "Tanzania",
  UA: "Ukraine", UG: "Uganda", UM: "United States Minor Outlying Islands", US: "United States",
  UY: "Uruguay", UZ: "Uzbekistan", VA: "Holy See", VC: "Saint Vincent and the Grenadines",
  VE: "Venezuela", VG: "British Virgin Islands", VI: "Virgin Islands", VN: "Viet Nam",
  VU: "Vanuatu", WF: "Wallis and Futuna", WS: "Samoa", YE: "Yemen", YT: "Mayotte",
  ZA: "South Africa", ZW: "Zimbabwe",
};

// browserTimeZone is this browser's time zone, when the router's list has it.
export function browserTimeZone(timeZones: string[]): string {
  const zone = Intl.DateTimeFormat().resolvedOptions().timeZone;
  return timeZones.includes(zone) ? zone : "";
}

// browserCountry is the country this browser's languages name, spelt the
// router's way, when the router's list has exactly that name. The region is
// the one of the first language tag that has one: ["fr", "en-GB", "fr-FR"]
// says the United Kingdom, and ["fr"] says nowhere. It is looked up by its
// code, so the browser's own name for it never matters.
export function browserCountry(countries: string[]): string {
  const spelt = REGION_COUNTRIES[firstRegion(navigator.languages)] ?? "";
  return countries.includes(spelt) ? spelt : "";
}

function firstRegion(tags: readonly string[]): string {
  for (const tag of tags) {
    try {
      const region = new Intl.Locale(tag).region;
      if (region) return region;
    } catch {
      // A tag Intl cannot read names no region.
    }
  }
  return "";
}
