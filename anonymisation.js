/* ANONYMISATION — bibliothèque commune des outils FIDAL Notaires
 *
 * Arbitrages de JFD (28/09, 01/10, 07/10 et 10/11/2026) :
 *  - une BIBLIOTHÈQUE et non une application : ce fichier unique, servi par
 *    le dépôt FIDAL-NOTAIRES/anonymisation (Vercel), chargé par chaque
 *    outil au démarrage par une balise <script> ;
 *  - elle tourne DANS LE NAVIGATEUR, sur le poste du collaborateur, AVANT
 *    tout envoi : le nominatif ne sort jamais de l'étude ;
 *  - elle REÇOIT UN TEXTE déjà extrait par l'outil appelant et REND LE TEXTE
 *    NETTOYÉ (10/11/2026) ;
 *  - un JEU DE RÈGLES PAR TYPE DE PIÈCE ; la LISTE DES TYPES est FIGÉE ICI :
 *    un type n'y entre qu'avec sa fiche de règles ;
 *  - type non qualifié : REFUS D'ENVOI ; « non défini » : TRAITEMENT MAXIMAL ;
 *  - actes : ZÉRO ANONYMISATION (données publiées) ;
 *  - le NUMÉRO DE VERSION change à CHAQUE modification d'une fiche de règles ;
 *  - une LIGNE DE JOURNAL par pièce traitée : date, outil appelant, type
 *    retenu, nom du fichier, éléments retirés, version.
 *
 * Usage :
 *   const r = FidalAnonymisation.anonymiser(texte, 'bail_commercial',
 *               { outil: 'MARTEAU', fichier: 'Bail.pdf' });
 *   if (!r.ok) → r.motif, r.geste (rien ne part)
 *   sinon     → r.texte (à envoyer), r.journal (ligne à consigner)
 *
 * Les éléments retirés sont REMPLACÉS par une étiquette numérotée
 * ([PERSONNE 1], [ADRESSE PERSONNELLE 1]…) : la même personne garde la même
 * étiquette dans toute la pièce, pour que l'analyse suive encore qui fait
 * quoi. Les sociétés, leur SIREN, l'adresse des locaux, les loyers et les
 * dates de l'acte ne sont pas touchés : ils font le sens de la pièce.
 */
(function (racine) {
  'use strict';

  var VERSION = '1.1.0'; // 19/12/2026 : fiche « acte pour clausier » (anonymiserActe) ; avant 1.0.0 (10/11/2026) : acte, bail commercial, bail d'habitation, non défini

  // ------------------------------------------------------------------
  // Liste de qualification, figée (arbitrage du 01/10/2026)
  // ------------------------------------------------------------------
  var TYPES = [
    { code: 'acte', libelle: 'Acte (données publiées, rien n\u2019est retiré)' },
    { code: 'bail_commercial', libelle: 'Bail commercial ou professionnel' },
    { code: 'bail_habitation', libelle: 'Bail d\u2019habitation' },
    { code: 'non_defini', libelle: 'Non défini (traitement maximal)' }
  ];

  var MOTIFS = {
    vide: { motif: 'Pièce vide ou sans texte exploitable', geste: 'Vérifier la pièce ; si c\u2019est une numérisation, demander un exemplaire lisible.' },
    non_qualifie: { motif: 'Pièce non qualifiée', geste: 'Choisir le type de la pièce dans la liste ; à défaut, « non défini ».' }
  };

  // ------------------------------------------------------------------
  // Motifs de repérage
  // ------------------------------------------------------------------
  var MAJ = 'A-ZÀÂÄÇÉÈÊËÎÏÔÖÙÛÜŸ';
  var MIN = 'a-zàâäçéèêëîïôöùûüÿ';
  var PRENOM = '[' + MAJ + '][' + MIN + ']+(?:-[' + MAJ + '][' + MIN + ']+)?';
  var NOM_MAJ = '[' + MAJ + '][' + MAJ + '\'\\-]+(?: [' + MAJ + '][' + MAJ + '\'\\-]+)?';
  var NOM_CAP = '[' + MAJ + '][' + MIN + ']+(?:-[' + MAJ + '][' + MIN + ']+)?';
  var CIVILITE = '(?:Monsieur|Madame|Mademoiselle|M\\.|Mme|Mlle|MM\\.|Mmes|Ma[îi]tre|Me|Docteur|Dr)';

  // « Monsieur Jean DUPONT », « Mme Marie-Claire Martin », « M. DUPONT »
  var R_CIVIL = new RegExp(CIVILITE + '\\s+(?:(?:' + PRENOM + '\\s+){0,3})(?:' + NOM_MAJ + '|' + NOM_CAP + ')', 'g');
  // « Jean DUPONT » (prénom puis nom en capitales), sans civilité
  var R_PRENOM_NOM = new RegExp('\\b' + PRENOM + '(?:\\s+' + PRENOM + '){0,2}\\s+' + NOM_MAJ + '\\b', 'g');
  // « né le 3 mars 1970 à Lille », « née le 03/03/1970 à … »
  var R_NAISSANCE = new RegExp('\\bn[ée]e?s?\\s+le\\s+[^,;\\n]{4,40}?\\s+à\\s+[^,;\\n]{2,60}', 'gi');
  // « demeurant 12 rue … » jusqu'à la ponctuation forte
  var R_DEMEURANT = /\b(demeurant|domicilié(?:e|s|es)?|résidant)\s+(?:à|au|aux|en)?\s*[^;\n]{4,140}?(?=[;\n]|,\s*(?:ci-après|né|née|de nationalité|marié|mariée|célibataire|pacsé|veuf|veuve|divorcé|divorcée|agissant)|\.\s|$)/gi;
  var R_COURRIEL = /\b[\w.+-]+@[\w-]+(?:\.[\w-]+)+\b/g;
  var R_TELEPHONE = /(?:\+33\s?|0)[1-9](?:[\s.-]?\d{2}){4}\b/g;
  var R_IBAN = /\bFR\d{2}(?:\s?[A-Z0-9]{4}){5}\s?[A-Z0-9]{1,3}\b/g;
  var R_SECU = /\b[12]\s?\d{2}\s?(?:0[1-9]|1[0-2])\s?(?:\d{2}|2[AB])\s?\d{3}\s?\d{3}(?:\s?\d{2})?\b/g;
  // Adresse libre (traitement maximal seulement) : « 12 bis rue des Lilas »
  var R_ADRESSE = /\b\d{1,4}(?:\s?(?:bis|ter|quater))?,?\s+(?:rue|avenue|av\.|boulevard|bd|place|allée|impasse|chemin|route|quai|cours|square|passage|résidence|lotissement)\s+[^,;\n\d]{2,50}?(?:\s\d{5}\s+[A-Za-zÀ-ÿ'’\-]+(?:[\s\-][A-Za-zÀ-ÿ'’]+){0,3}?)?(?=[,;\n.]|\s(?:sont|est|et|ci-après|dont)\b|$)/gi;

  // Mots qu'une capitale initiale ne rend pas nominatifs : on ne les prend
  // jamais pour un prénom (début de phrase, intitulés d'article…).
  var NON_PRENOMS = /^(Article|Le|La|Les|Un|Une|Des|Du|De|Au|Aux|En|Par|Pour|Sur|Dans|Entre|Il|Elle|Ils|Elles|Ce|Cette|Ces|Lequel|Laquelle|Chapitre|Titre|Section|Annexe|Société|Bailleur|Preneur|Locataire|Propriétaire|Caution|Gérant|Président|Directeur|Ville|Commune|Département|Conditions|Durée|Loyer|Charges|Destination|Fait|Signé|Paraphe)$/;

  function etiqueteur() {
    var vus = {}, n = {};
    return function (genre, valeur) {
      var v = valeur.replace(/\s+/g, ' ').trim();
      // Une personne garde la même étiquette dans toute la pièce : la clé
      // est son NOM en capitales (« Monsieur Jean DUPONT » = « M. DUPONT »).
      if (genre === 'PERSONNE') { var noms = v.match(/[A-ZÀÂÄÇÉÈÊËÎÏÔÖÙÛÜŸ][A-ZÀÂÄÇÉÈÊËÎÏÔÖÙÛÜŸ'\-]+/g); if (noms) v = noms[noms.length - 1]; }
      var cle = genre + '|' + v.toUpperCase();
      if (!vus[cle]) { n[genre] = (n[genre] || 0) + 1; vus[cle] = '[' + genre + ' ' + n[genre] + ']'; }
      return vus[cle];
    };
  }

  function appliquer(texte, regles) {
    var et = etiqueteur();
    var compte = {};
    var t = texte;
    regles.forEach(function (r) {
      t = t.replace(r.motif, function (m) {
        var debut = m.split(/\s+/)[0];
        if (r.filtre && !r.filtre(m, debut)) return m;
        compte[r.genre] = (compte[r.genre] || 0) + 1;
        if (r.garder) return m.match(r.garder)[0] + ' ' + et(r.genre, m);
        return et(r.genre, m);
      });
    });
    return { texte: t, compte: compte };
  }

  var filtrePrenom = function (m, debut) { return !NON_PRENOMS.test(debut); };

  // Les règles communes aux personnes physiques
  var PERSONNES = [
    { genre: 'COURRIEL', motif: R_COURRIEL },
    { genre: 'TÉLÉPHONE', motif: R_TELEPHONE },
    { genre: 'IBAN', motif: R_IBAN },
    { genre: 'NUMÉRO DE SÉCURITÉ SOCIALE', motif: R_SECU },
    { genre: 'NAISSANCE', motif: R_NAISSANCE },
    { genre: 'ADRESSE PERSONNELLE', motif: R_DEMEURANT, garder: /^\S+/ },
    { genre: 'PERSONNE', motif: R_CIVIL },
    { genre: 'PERSONNE', motif: R_PRENOM_NOM, filtre: filtrePrenom }
  ];

  // ------------------------------------------------------------------
  // Fiches de règles
  // ------------------------------------------------------------------
  var FICHES = {
    // Actes : rien n'est retiré (arbitrage du 28/09/2026).
    acte: [],
    // Bail commercial : les parties sont en général des sociétés, dont le nom
    // est public et fait le sens du bail ; on retire les personnes physiques
    // (représentants, cautions, gérants), leurs coordonnées et leur état civil.
    bail_commercial: PERSONNES,
    // Bail d'habitation : mêmes règles ; les locataires y sont presque
    // toujours des personnes physiques, leur ancienne adresse comprise.
    bail_habitation: PERSONNES,
    // Non défini : traitement maximal — en plus, toute adresse libre.
    non_defini: PERSONNES.concat([{ genre: 'ADRESSE', motif: R_ADRESSE }])
  };

  function anonymiser(texte, type, options) {
    options = options || {};
    var t = String(texte == null ? '' : texte);
    var base = { version: VERSION, type: type || null };
    if (!type || !FICHES.hasOwnProperty(type)) {
      return Object.assign({ ok: false, code: 'non_qualifie' }, MOTIFS.non_qualifie, base);
    }
    if (t.replace(/\s+/g, '').length < 40) {
      return Object.assign({ ok: false, code: 'vide' }, MOTIFS.vide, base);
    }
    var r = appliquer(t, FICHES[type]);
    var total = 0;
    for (var k in r.compte) total += r.compte[k];
    return {
      ok: true,
      texte: r.texte,
      version: VERSION,
      type: type,
      retires: r.compte,
      journal: {
        date: new Date().toISOString(),
        outil: options.outil || null,
        type: type,
        fichier: options.fichier || null,
        elements_retires: total,
        detail: r.compte,
        version: VERSION
      }
    };
  }

  // ==================================================================
  // FICHE « ACTE POUR CLAUSIER » (arbitrages du 07/10 et du 19/12/2026)
  // ------------------------------------------------------------------
  // Pour les actes NON PUBLIÉS (donation entre époux…) donnés à Claude pour
  // le prédécoupage de MONETA. On ne supprime pas : on REMPLACE noms,
  // prix, dates, adresses, cadastre… par des CHAMPS ([PERSONNE 1],
  // [MONTANT 2]…), que le collaborateur peut renommer ([DONATEUR]…).
  // Exigence : AUCUNE ERREUR. D'où trois filets :
  //  1) un nom trouvé une fois est remplacé PARTOUT (même seul, sans
  //     civilité ni prénom), et un prénom isolé reprend l'étiquette de sa
  //     personne ;
  //  2) tout mot en capitales ou à majuscule initiale qui n'est ni un mot
  //     d'acte connu ni déjà remplacé est rendu dans « a_verifier » : la
  //     page bloque l'export tant que chacun n'est pas tranché ;
  //  3) au prédécoupage, Claude signale tout nom resté ou champ incohérent.
  // Cette fiche n'entre PAS dans la liste de qualification des autres
  // outils (TYPES) : elle sert au seul prédécoupage des actes.
  // ==================================================================

  var LETTRE = 'A-Za-zÀ-ÖØ-öø-ÿ';
  var AV = '(?<![' + LETTRE + '])';      // pas de lettre avant
  var AP = '(?![' + LETTRE + '])';       // pas de lettre après
  var NOMBRES = '(?:zéro|zero|un|une|deux|trois|quatre|cinq|six|sept|huit|neuf|dix|onze|douze|treize|quatorze|quinze|seize|vingts?|trente|quarante|cinquante|soixante|cents?|mille|mil|millions?|milliards?|et)';
  var SUITE_NOMBRES = AV + NOMBRES + '(?:[\\s\\-]+' + NOMBRES + ')*' + AP;
  var MOIS = '(?:janvier|février|fevrier|mars|avril|mai|juin|juillet|août|aout|septembre|octobre|novembre|décembre|decembre)';

  // Montants : « 100 000 EUR », « 250.000,50 € », « CENT MILLE EUROS »,
  // « deux millions d'euros ».
  var RA_MONTANT_CHIFFRES = new RegExp('(?<![\\d])\\d{1,3}(?:[ .\\u00a0\\u202f]\\d{3})*(?:,\\d{1,2})?\\s?(?:€|euros?|EUR)' + AP, 'gi');
  var RA_MONTANT_LETTRES = new RegExp(SUITE_NOMBRES + '(?:\\s+d[\'’]\\s*|\\s+)euros?' + AP + '(?:\\s+et\\s+' + SUITE_NOMBRES + '\\s+centimes?)?', 'gi');
  // Dates : « 03/03/1970 », « 1er mars 2026 », « le quinze janvier »,
  // « premier mars deux mille vingt-six », « mars 2025 », « l'an deux mille vingt-six ».
  var RA_DATE_CHIFFRES = /(?<![\d\/])\d{1,2}[\/.\-]\d{1,2}[\/.\-](?:\d{4}|\d{2})(?![\d\/])/g;
  var RA_DATE_MOIS = new RegExp('(?:(?<![\\d])\\d{1,2}(?:er)?|' + AV + 'premier|' + SUITE_NOMBRES + ')\\s+' + MOIS + AP + '(?:\\s+(?:\\d{4}(?!\\d)|' + SUITE_NOMBRES + '))?', 'gi');
  var RA_DATE_MOIS_AN = new RegExp(AV + MOIS + '\\s+\\d{4}(?!\\d)', 'gi');
  var RA_DATE_AN = new RegExp(AV + 'l[\'’]an\\s+' + SUITE_NOMBRES, 'gi');
  // Cadastre : « section AB numéro 123 », « cadastré AB n° 45 et 46 »,
  // et, dans les tableaux, une case « AB » suivie d'une case « 123 ».
  var RA_CADASTRE = new RegExp(AV + '(?:section\\s+|cadastr[ée]e?s?\\s+(?:section\\s+)?)[A-Z]{1,2}\\s*,?\\s*(?:n[°o]s?\\.?|numéros?)?\\s*\\d{1,4}(?:\\s*(?:,|et|à)\\s*(?:n[°o]\\s*)?\\d{1,4})*', 'g');
  var RA_CADASTRE_TABLEAU = /(^|\n)[ \t]*([A-Z]{1,2})[ \t]*\n+[ \t]*(\d{1,4})[ \t]*(?=\n|$)/g;
  // Numéros d'immatriculation (SIREN, SIRET, RCS), seulement s'ils sont annoncés.
  var RA_SIREN = /(?<![\d])\d{3}[ \u00a0]?\d{3}[ \u00a0]?\d{3}(?:[ \u00a0]?\d{5})?(?![\d])/g;
  // « née DUPONT », « épouse MARTIN », « veuve de Monsieur LEROY »
  var RA_LIEN = new RegExp(AV + '(épouse|époux|née|veuve|veuf|divorcée|divorcé)(\\s+(?:de\\s+)?(?:Monsieur\\s+|Madame\\s+|M\\.\\s+|Mme\\s+)?)(' + NOM_MAJ + ')' + AP, 'g');

  // Mots d'acte écrits en capitales qui ne sont jamais des noms (comparés
  // sans accents). Liste à compléter au fil des actes : un ajout ici change
  // le numéro de version.
  var MOTS_ACTE = ('ARTICLE ARTICLES TITRE CHAPITRE PARTIE PARTIES PREMIERE PREMIER DEUXIEME TROISIEME QUATRIEME CINQUIEME SIXIEME ' +
    'DONATION DONATIONS PARTAGE DONATEUR DONATEURS DONATRICE DONATRICES DONATAIRE DONATAIRES ATTRIBUTAIRE ATTRIBUTAIRES ' +
    'ENTRE EPOUX EPOUSE CONJOINT CONJOINTS SURVIVANT VENDEUR VENDEURS VENDERESSE ACQUEREUR ACQUEREURS BENEFICIAIRE BENEFICIAIRES ' +
    'PROMETTANT PROMESSE VENTE NOTAIRE NOTAIRES SOUSSIGNE SOUSSIGNEE OFFICE ETUDE ETAT CIVIL BIEN BIENS IMMEUBLE IMMEUBLES PRIX CHARGES CONDITIONS ' +
    'DESIGNATION ORIGINE PROPRIETE PROPRIETES PUBLICITE FONCIERE SERVICE ACTE ACTES IDENTIFICATION PRESENCE REPRESENTATION REPRESENTE REPRESENTEE ' +
    'DECLARATIONS DECLARATION FISCALES FISCALE ENREGISTREMENT AFFIRMATION SINCERITE ELECTION DOMICILE FIN LOT LOTS SECTION ' +
    'EUROS EURO EUR SCI SARL SAS SASU SA SNC SCP SELARL SELAS EURL GIE RCS SIREN SIRET TVA CGI DPE ERP PLU DIA CU ' +
    'ET OU LE LA LES DE DU DES AU AUX EN PAR POUR SUR UN UNE IL ILS ELLE ELLES AN ANS QUI QUE DONT A L D N NO CE CET CETTE CES SON SA SES LEUR LEURS ' +
    'MILLE MIL CENT CENTS VINGT TRENTE QUARANTE CINQUANTE SOIXANTE DIX ONZE DOUZE TREIZE QUATORZE QUINZE SEIZE DEUX TROIS QUATRE CINQ SIX SEPT HUIT NEUF ' +
    'JANVIER FEVRIER MARS AVRIL MAI JUIN JUILLET AOUT SEPTEMBRE OCTOBRE NOVEMBRE DECEMBRE ' +
    'DECES USUFRUIT USUFRUITIER USUFRUITIERE NUE NU PLEINE RESERVE RESERVATAIRE QUOTITE DISPONIBLE RAPPORT REDUCTION RETOUR INTERDICTION ALIENER HYPOTHEQUER ' +
    'HYPOTHEQUE PRIVILEGE CERTIFICAT ANNEXE ANNEXES OBJET ESTIMATION EVALUATION VALEUR VALEURS REGIME MATRIMONIAL COMMUNAUTE SEPARATION PACS CAPACITE ABSENCE ' +
    'OBSERVATIONS OBSERVATION MENTION MENTIONS DROITS DROIT FRAIS PAIEMENT QUITTANCE ACCEPTATION ACCEPTE ACCEPTENT CHARGE CHARGES CLAUSE CLAUSES ' +
    'MONSIEUR MADAME MADEMOISELLE MAITRE ME M MME MLLE MM MMES DOCTEUR DR FRANCE REPUBLIQUE FRANCAISE FRANCAIS NATIONALITE ' +
    'EXPOSE PREALABLE DISPOSITIONS GENERALES PARTICULIERES FINALES DIVERSES DONT ACTE FAIT SIGNE SIGNATURE SIGNATURES PARAPHE PARAPHES ' +
    'LIQUIDATION MASSE CALCUL TOTAL SOULTE SOULTES LOTISSEMENT COPROPRIETE SYNDIC TERRAIN MAISON APPARTEMENT CAVE PARKING GARAGE ' +
    'CONSTITUTION PERSONNE PERSONNES PHYSIQUE PHYSIQUES MORALE MORALES ASSOCIE ASSOCIES GERANT GERANTE SOCIETE SOCIETES PROCURATION MANDAT MANDATAIRE ' +
    'COMPARUTION COMPARANT COMPARANTS INTERVENTION INTERVENANT SUBROGATION TESTAMENT TESTAMENTS SUCCESSION LEGS ' +
    'PARIS PATRIMOINE IMMOBILIER IMMOBILIERE CIVILE FAMILIALE HOLDING GROUPE INVESTISSEMENT INVESTISSEMENTS ' +
    'II III IV VI VII VIII IX XI XII XIII XIV XV XVI XVII XVIII XIX XX FIDAL').split(/\s+/);
  // Mots à majuscule initiale courants dans un acte (hors début de phrase).
  var MOTS_MAJ = ('Monsieur Madame Mademoiselle Maître Docteur République Française Français Française France Code Codes Etat État Conseil Cour Cassation Tribunal ' +
    'Trésor Public Service Services Publicité Foncière Ministère Direction Générale Finances Publiques Notaire Notaires Office Chambre Supérieur Notariat ' +
    'Europe Union Européenne Paris Fidal Euros Euro Article Articles Titre Chapitre Section Annexe Annexes Lot Lots Partie Parties ' +
    'Janvier Février Mars Avril Mai Juin Juillet Août Septembre Octobre Novembre Décembre Lundi Mardi Mercredi Jeudi Vendredi Samedi Dimanche ' +
    'Donateur Donateurs Donatrice Donataire Donataires Vendeur Acquéreur Bénéficiaire Promettant Société Sociétés Bien Biens Immeuble ' +
    'Commune Département Préfecture Mairie Maire Ville Région Cadastre Impôts Fisc Administration Etude Étude Internet').split(/\s+/);

  function sansAccent(s) { return s.normalize('NFD').replace(/[\u0300-\u036f]/g, ''); }
  var ENS_ACTE = {}; MOTS_ACTE.forEach(function (m) { ENS_ACTE[m] = 1; });
  var ENS_MAJ = {}; MOTS_MAJ.forEach(function (m) { ENS_MAJ[sansAccent(m).toUpperCase()] = 1; });
  function motActe(m) { return !!ENS_ACTE[sansAccent(m).toUpperCase().replace(/['’]/g, '')]; }
  function nomsCapitales(s) { return s.match(new RegExp('[' + MAJ + '][' + MAJ + '\'\\-]+', 'g')) || []; }
  function echapper(s) { return s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'); }

  // Remplace seulement HORS des étiquettes déjà posées.
  var R_ETIQUETTE = /(\[[A-ZÀ-ÖØ-Þ' \-]+ \d+\])/;
  function horsEtiquettes(t, re, fn) {
    return t.split(R_ETIQUETTE).map(function (bout, i) {
      if (i % 2 === 1) return bout;
      return bout.replace(re, fn);
    }).join('');
  }
  // Une date citée dans une référence de texte (« loi du 6 juillet 1989 »)
  // n'est pas une donnée du dossier : on la garde.
  function referenceDeTexte(avant) {
    return /(loi|décret|decret|ordonnance|arrêté|arrete|circulaire|directive|règlement|reglement|code|instruction|BOI|BOFiP|arrêt|arret|jurisprudence)\b[^.\n]{0,60}$/i.test(avant.slice(-80));
  }

  function anonymiserActe(texte, options) {
    options = options || {};
    var t = String(texte == null ? '' : texte).replace(/\r\n?/g, '\n');
    if (t.replace(/\s+/g, '').length < 40) {
      return Object.assign({ ok: false, code: 'vide', version: VERSION, type: 'acte_clausier' }, MOTIFS.vide);
    }
    var vus = {}, n = {}, table = {}, compte = {};
    function etiq(genre, valeur, cle) {
      var v = valeur.replace(/\s+/g, ' ').trim();
      var k = genre + '|' + sansAccent(cle || v).toUpperCase();
      if (!vus[k]) { n[genre] = (n[genre] || 0) + 1; vus[k] = '[' + genre + ' ' + n[genre] + ']'; table[vus[k]] = []; }
      if (table[vus[k]].indexOf(v) < 0) table[vus[k]].push(v);
      compte[genre] = (compte[genre] || 0) + 1;
      return vus[k];
    }
    function noter_table(e, v) { v = v.replace(/\s+/g, ' ').trim(); if (table[e].indexOf(v) < 0) table[e].push(v); }
    function nouvelle(genre) { n[genre] = (n[genre] || 0) + 1; var e = '[' + genre + ' ' + n[genre] + ']'; table[e] = []; return e; }

    // Personnes : une étiquette par personne (prénom + nom), pour que les
    // donataires d'une même famille restent DISTINCTS. Un nom de famille seul
    // reprend l'étiquette de la personne s'il n'y en a qu'une à le porter,
    // sinon une étiquette [NOM n] (ex. « SCI LEFÈVRE PATRIMOINE »).
    var personnes = {};   // « PRÉNOMS NOM » -> étiquette
    var parNom = {};      // NOM -> [clés de personnes]
    var prenomsDe = {};   // Prénom -> [étiquettes]
    var etiqNom = {};     // NOM -> étiquette [NOM n]
    var CIVILITES = /^(Monsieur|Madame|Mademoiselle|M\.|Mme|Mlle|MM\.|Mmes|Maître|Maitre|Me|Docteur|Dr)$/;
    function decomposer(brut, viaCivilite) {
      var mots = brut.trim().split(/\s+/).filter(function (w) { return !CIVILITES.test(w); });
      var caps = mots.filter(function (w) { return new RegExp('^[' + MAJ + '][' + MAJ + '\'\\-]+$').test(w) && !motActe(w); });
      var nom = caps.length ? caps[caps.length - 1] : null;
      var prenoms = mots.filter(function (w) {
        return new RegExp('^' + PRENOM + '$').test(w) && !NON_PRENOMS.test(w) && !ENS_MAJ[sansAccent(w).toUpperCase()];
      });
      if (!nom && viaCivilite && prenoms.length) nom = prenoms.pop(); // « Maître Sophie Bernard »
      if (!nom) return null;
      return { nom: sansAccent(nom).toUpperCase(), forme: nom, prenoms: prenoms };
    }
    function inscrire(d) {
      var cle = d.prenoms.length ? d.prenoms.join(' ') + ' ' + d.nom : null;
      if (cle && !personnes[cle]) {
        personnes[cle] = nouvelle('PERSONNE');
        parNom[d.nom] = parNom[d.nom] || [];
        parNom[d.nom].push(cle);
        d.prenoms.forEach(function (p) {
          prenomsDe[p] = prenomsDe[p] || [];
          if (prenomsDe[p].indexOf(personnes[cle]) < 0) prenomsDe[p].push(personnes[cle]);
        });
      }
      if (!cle && !parNom[d.nom]) parNom[d.nom] = [];
    }
    function etiquetteNom(nom) {
      var lst = parNom[nom] || [];
      if (lst.length === 1) return personnes[lst[0]];
      if (lst.length === 0) { // nom jamais vu avec un prénom : une personne à part entière
        personnes[nom] = personnes[nom] || nouvelle('PERSONNE');
        parNom[nom] = [nom];
        return personnes[nom];
      }
      return etiqNom[nom] || (etiqNom[nom] = nouvelle('NOM'));
    }
    function resoudre(brut, viaCivilite) {
      var d = decomposer(brut, viaCivilite);
      if (!d) return null;
      var e = d.prenoms.length ? personnes[d.prenoms.join(' ') + ' ' + d.nom] : etiquetteNom(d.nom);
      noter_table(e, brut);
      compte[e.indexOf('[NOM') === 0 ? 'NOM' : 'PERSONNE'] = (compte[e.indexOf('[NOM') === 0 ? 'NOM' : 'PERSONNE'] || 0) + 1;
      return e;
    }

    // 1. Coordonnées et numéros
    [['COURRIEL', R_COURRIEL], ['TÉLÉPHONE', R_TELEPHONE], ['IBAN', R_IBAN], ['NUMÉRO DE SÉCURITÉ SOCIALE', R_SECU]].forEach(function (r) {
      t = horsEtiquettes(t, r[1], function (m) { return etiq(r[0], m); });
    });
    // 2. Adresses : « demeurant … » (le verbe reste), puis adresses libres
    t = horsEtiquettes(t, R_DEMEURANT, function (m) { var v = m.match(/^\S+/)[0]; return v + ' ' + etiq('ADRESSE', m.slice(v.length)); });
    t = horsEtiquettes(t, R_ADRESSE, function (m) { return etiq('ADRESSE', m); });
    // 3. Naissance (date et lieu ensemble)
    t = horsEtiquettes(t, R_NAISSANCE, function (m) { return etiq('NAISSANCE', m); });
    // 4. Cadastre
    t = horsEtiquettes(t, RA_CADASTRE, function (m) { return etiq('CADASTRE', m); });
    t = horsEtiquettes(t, RA_CADASTRE_TABLEAU, function (m, debut, sec, num) {
      if (motActe(sec)) return m;
      return debut + etiq('CADASTRE', sec + ' ' + num);
    });
    // 5. Montants
    t = horsEtiquettes(t, RA_MONTANT_CHIFFRES, function (m) { return etiq('MONTANT', m); });
    t = horsEtiquettes(t, RA_MONTANT_LETTRES, function (m) { return /^\s*et\b/i.test(m) ? m : etiq('MONTANT', m); });
    // 6. Dates (sauf références de textes)
    [RA_DATE_CHIFFRES, RA_DATE_MOIS, RA_DATE_MOIS_AN, RA_DATE_AN].forEach(function (re) {
      t = horsEtiquettes(t, re, function () {
        var a = arguments, m = a[0], pos = a[a.length - 2], s = a[a.length - 1];
        if (/^\s*et\b/i.test(m)) return m;
        if (referenceDeTexte(s.slice(0, pos))) return m;
        return etiq('DATE', m);
      });
    });
    // 7. Immatriculations annoncées
    t = horsEtiquettes(t, RA_SIREN, function () {
      var a = arguments, m = a[0], pos = a[a.length - 2], s = a[a.length - 1];
      return /(SIREN|SIRET|RCS|immatricul\w*|numéro unique)[^.\n]{0,40}$/i.test(s.slice(Math.max(0, pos - 60), pos)) ? etiq('IMMATRICULATION', m) : m;
    });
    // 8. Personnes — d'abord on RECENSE tout l'acte (pour savoir combien de
    // personnes portent chaque nom), ensuite on remplace.
    var formes = {}; // NOM -> graphies rencontrées (LEFÈVRE, Lefèvre…)
    function forme(d) { formes[d.nom] = formes[d.nom] || {}; formes[d.nom][d.forme] = 1; }
    t.split(R_ETIQUETTE).forEach(function (bout, i) {
      if (i % 2 === 1) return;
      bout.replace(R_CIVIL, function (m) { var d = decomposer(m, true); if (d) { inscrire(d); forme(d); } return m; });
      bout.replace(R_PRENOM_NOM, function (m) {
        if (NON_PRENOMS.test(m.split(/\s+/)[0])) return m;
        var d = decomposer(m, false); if (d) { inscrire(d); forme(d); } return m;
      });
      bout.replace(RA_LIEN, function (m, lien, entre, nom) { var d = decomposer(nom, false); if (d) { inscrire(d); forme(d); } return m; });
    });
    t = horsEtiquettes(t, RA_LIEN, function (m, lien, entre, nom) { var e = resoudre(nom, false); return e ? lien + entre + e : m; });
    t = horsEtiquettes(t, R_CIVIL, function (m) { return resoudre(m, true) || m; });
    t = horsEtiquettes(t, R_PRENOM_NOM, function (m) {
      if (NON_PRENOMS.test(m.split(/\s+/)[0])) return m;
      return resoudre(m, false) || m;
    });
    // 9. Noms ajoutés à la main par le collaborateur (filet n° 2)
    (options.noms || []).forEach(function (nm) {
      var f = String(nm).trim(); if (f.length < 2) return;
      var c = sansAccent(f).toUpperCase();
      if (!parNom[c]) parNom[c] = [];
      formes[c] = formes[c] || {}; formes[c][f] = 1;
    });
    // 10. Propagation : un nom trouvé une fois est remplacé PARTOUT, seul,
    // en capitales comme en minuscules à majuscule initiale.
    Object.keys(parNom).sort(function (a, b) { return b.length - a.length; }).forEach(function (c) {
      var vues = {}; vues[c] = 1;
      Object.keys(formes[c] || {}).forEach(function (f) { vues[f] = 1; vues[f.toUpperCase()] = 1; vues[f.charAt(0) + f.slice(1).toLowerCase()] = 1; });
      var alt = Object.keys(vues).sort(function (a, b) { return b.length - a.length; }).map(echapper).join('|');
      var re = new RegExp('(?<![' + LETTRE + '\\-])(?:' + alt + ')(?![' + LETTRE + '\\-])', 'g');
      t = horsEtiquettes(t, re, function (m) {
        var e = etiquetteNom(c); noter_table(e, m);
        compte[e.indexOf('[NOM') === 0 ? 'NOM' : 'PERSONNE'] = (compte[e.indexOf('[NOM') === 0 ? 'NOM' : 'PERSONNE'] || 0) + 1;
        return e;
      });
    });
    // 11. Prénoms isolés : l'étiquette de leur personne (si un seul porteur)
    var ambigus = [];
    Object.keys(prenomsDe).forEach(function (p) {
      if (prenomsDe[p].length > 1) { ambigus.push(p); return; }
      var e = prenomsDe[p][0];
      t = horsEtiquettes(t, new RegExp(AV + echapper(p) + AP, 'g'), function (m) { noter_table(e, m); compte.PERSONNE = (compte.PERSONNE || 0) + 1; return e; });
    });

    // Filet n° 2 : ce qui reste et pourrait être un nom
    var garder = {}; (options.garder || []).forEach(function (g) { garder[sansAccent(String(g)).toUpperCase()] = 1; });
    var restes = {};
    var motsMin = {};
    t.replace(new RegExp(AV + '[' + MIN + ']+(?:-[' + MIN + ']+)*' + AP, 'g'), function (w) { motsMin[w] = 1; return w; });
    var minuscules = { test: function (s) { return !!motsMin[s.trim()]; } };
    function noter(mot, raison) {
      var c = sansAccent(mot).toUpperCase();
      if (garder[c]) return;
      restes[c] = restes[c] || { mot: mot, nombre: 0, raison: raison };
      restes[c].nombre++;
    }
    t.split(R_ETIQUETTE).forEach(function (bout, i) {
      if (i % 2 === 1) return;
      bout.replace(new RegExp(AV + '[' + MAJ + '][' + MAJ + '\'’\\-]+' + AP, 'g'), function (m) {
        var propre = m.replace(/['’\-]+$/, '');
        if (propre.length < 2 || motActe(propre) || propre.split(/['’\-]/).every(motActe)) return m;
        noter(propre, 'en capitales');
        return m;
      });
      bout.replace(new RegExp(AV + '[' + MAJ + '][' + MIN + ']{2,}(?:-[' + MAJ + '][' + MIN + ']+)?' + AP, 'g'), function (m, pos, s) {
        if (ENS_MAJ[sansAccent(m).toUpperCase()] || NON_PRENOMS.test(m)) return m;
        var avant = s.slice(Math.max(0, pos - 4), pos);
        if (pos === 0 || /(^|[.!?:;«(\n\u2022\-–—]|\d\)?|°\))\s*$/.test(avant)) {
          // Début de phrase : on ne le signale que si le mot n'apparaît JAMAIS
          // en minuscules ailleurs dans l'acte (« Dupuis, clerc… » est signalé,
          // « Les biens… » ne l'est pas).
          if (minuscules.test(' ' + m.toLowerCase() + ' ')) return m;
          noter(m, 'en début de phrase, jamais écrit en minuscules');
          return m;
        }
        noter(m, ambigus.indexOf(m) >= 0 ? 'prénom porté par plusieurs personnes' : 'majuscule en milieu de phrase');
        return m;
      });
    });
    ambigus.forEach(function (p) { if (!restes[sansAccent(p).toUpperCase()] && t.indexOf(p) >= 0) noter(p, 'prénom porté par plusieurs personnes'); });
    var a_verifier = Object.keys(restes).map(function (k) { return restes[k]; }).sort(function (a, b) { return b.nombre - a.nombre || a.mot.localeCompare(b.mot); });

    // Renommage des champs par le collaborateur ([PERSONNE 1] -> [DONATEUR])
    var ren = options.renommer || {};
    Object.keys(ren).forEach(function (e) {
      var nv = String(ren[e] || '').trim().toUpperCase().replace(/[\[\]]/g, '');
      if (!nv || !table[e]) return;
      t = t.split(e).join('[' + nv + ']');
    });

    var total = 0; for (var g in compte) total += compte[g];
    return {
      ok: true, texte: t, version: VERSION, type: 'acte_clausier',
      table: table, retires: compte, a_verifier: a_verifier,
      journal: { date: new Date().toISOString(), outil: options.outil || null, type: 'acte_clausier', fichier: options.fichier || null, elements_retires: total, detail: compte, version: VERSION }
    };
  }

  racine.FidalAnonymisation = {
    version: VERSION,
    types: TYPES.slice(),
    anonymiser: anonymiser,
    anonymiserActe: anonymiserActe
  };
})(typeof window !== 'undefined' ? window : globalThis);
