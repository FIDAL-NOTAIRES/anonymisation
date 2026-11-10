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

  var VERSION = '1.0.0'; // 10/11/2026 : fiches acte, bail commercial, bail d'habitation, non défini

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

  racine.FidalAnonymisation = {
    version: VERSION,
    types: TYPES.slice(),
    anonymiser: anonymiser
  };
})(typeof window !== 'undefined' ? window : globalThis);
