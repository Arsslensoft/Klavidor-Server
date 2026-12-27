// The words of the account pages, the vault key's replacement, the Recovery Kit and spaces, added
// when a module that names one of them is loaded, so that the sign-in screen does not carry them.
// Every such module imports this one (i18n.test.ts checks it): the words are there before an id can
// be asked for, whichever page or dialog asks. `t` reads the same object.
import account from './en.account.json';
import { messages } from './index';

Object.assign(messages, account);
